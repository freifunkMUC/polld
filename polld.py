#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2019 Jan Lübbe
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileContributor: 2025 Kilian Schauer
import asyncio
import errno
import ipaddress
import json
import logging
import logging.config
import os
import random
import sys
import time
import traceback
import yaml
import zlib
from abc import ABC, abstractmethod
from copy import deepcopy
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import aiohttp

from influxdb_writer import InfluxWriter

DEFAULT_CONFIG_PATH = "/etc/polld.yaml"

POLL_INTERVAL = 60
PRUNE_INTERVAL = 5 * POLL_INTERVAL
# Cache times for the HTTP mesh neighbour discovery of a node.
# neighbours-batadv only lists interfaces that have a neighbour now, so refresh
# it often: a new Wi-Fi mesh link must not stay hidden for a long time.
INTERFACES_MAX_AGE = 120
NEIGHBOURS_MAX_AGE = 600
# HTTP mesh neighbour discovery: a new run starts every HTTP_POLL_INTERVAL
# seconds (or when the previous run ends, if it takes longer).
HTTP_POLL_INTERVAL = 10
HTTP_POLL_CONCURRENCY = 64
# A new MAC starts with 5 tries (7 if it answers respondd), and each answered
# respondd poll adds 1 net. Thus 6 means "answered at least once".
HTTP_POLL_CUTOFF = 6
YANIC_ADDR: Tuple[str, int]
# UDP port the respondd replies are sent to, 0 = random
LISTEN_PORT = 0
RESPONDD_TOPICS: List[str] = ["nodeinfo", "statistics", "neighbours", "wireguard"]
REQUEST: bytes = f"GET {' '.join(RESPONDD_TOPICS)}".encode("ascii")


logger = logging.getLogger("polld")

# dict of mesh mac addresses of indirect nodes, with {ip1: remaining_tries, ip2: remaining_tries, ...} as value
meshed_mac_ips: Dict[str, Dict[str, int]] = dict()
# map of last request timestamps
pings = dict()

session: aiohttp.ClientSession

influxdb_queue = []

# aioetcd3 client of ffbstools, only set when etcd is the node list source
etcd_client: Optional[Any] = None


def influxdb_wireguard(address, info):
    node_id = None
    for v in info.values():
        if "node_id" in v:
            node_id = v["node_id"]
    if node_id is None:
        logger.info("no node_id found in data from %s", address[0])
        return
    if "wireguard" not in info:
        logger.info("no wireguard report found in data from %s", address[0])
        return
    points = []
    for if_name, if_info in info["wireguard"]["interfaces"].items():
        for peer_key, peer_info in if_info["peers"].items():
            points.append(
                {
                    "measurement": "wireguard",
                    "tags": {
                        "nodeid": node_id,
                        "interface": if_name,
                        "peer": peer_key,
                    },
                    "fields": {
                        "handshake": peer_info.get("handshake"),
                        "rx": peer_info["transfer_rx"],
                        "tx": peer_info["transfer_tx"],
                    },
                }
            )
    influxdb_queue.extend(points)


def influxdb_delay(address, info, delay):
    node_id = None
    for v in info.values():
        if "node_id" in v:
            node_id = v["node_id"]
    if node_id is None:
        logger.info("no node_id found in data from %s", address[0])
        return
    points = []
    points.append(
        {
            "measurement": "respondd-delay",
            "tags": {
                "nodeid": node_id,
            },
            "fields": {
                "rtt": delay,
            },
        }
    )
    influxdb_queue.extend(points)


class Node:
    _nodes = {}

    def __init__(self, address):
        self.address = address
        self._interfaces = None
        self._interfaces_ts = -INTERFACES_MAX_AGE
        self._neighbours = None
        self._neighbours_ts = -NEIGHBOURS_MAX_AGE

    async def get_interfaces(self):
        age = time.monotonic() - self._interfaces_ts
        if age < INTERFACES_MAX_AGE:
            return self._interfaces
        self._interfaces_ts = time.monotonic()
        # Keep the known interfaces if the refresh fails.
        interfaces = set(self._interfaces or ())

        try:
            async with session.get(
                "http://[{}]/cgi-bin/dyn/neighbours-batadv".format(self.address)
            ) as resp:
                line = await resp.content.readline()
                resp.close()
        except asyncio.TimeoutError:
            logger.info("http read for interfaces from %s timed out", self.address)
            return self._interfaces
        except aiohttp.ClientConnectorError:
            return self._interfaces

        logger.debug("neighbours-batadv: %s", line.decode(errors="replace"))
        if not line.startswith(b"data: "):
            return self._interfaces
        data = json.loads(line[6:].decode("utf-8", errors="replace"))
        for neighbour in data.values():
            ifname = neighbour.get("ifname")
            if ifname:
                interfaces.add(ifname)

        new = interfaces - (self._interfaces or set())
        if new and self._interfaces:
            # A new mesh link: query its neighbours now, not at the next refresh.
            logger.info("new mesh interfaces on %s: %s", self.address, sorted(new))
            self._neighbours_ts = -NEIGHBOURS_MAX_AGE
        self._interfaces = interfaces or None
        return self._interfaces

    async def get_neighbours(self):
        interfaces = await self.get_interfaces()
        age = time.monotonic() - self._neighbours_ts
        if age < NEIGHBOURS_MAX_AGE:
            return self._neighbours
        elif not interfaces:
            return None
        else:
            neighbours = {}
            self._neighbours = None
            self._neighbours_ts = time.monotonic()

        for interface in interfaces:
            try:
                async with session.get(
                    "http://[{}]/cgi-bin/dyn/neighbours-nodeinfo?{}".format(
                        self.address, interface
                    )
                ) as resp:
                    async for line in resp.content:
                        if not line.startswith(b"data: "):
                            continue
                        logger.debug(
                            "neighbours-nodeinfo: %s: %s",
                            self.address,
                            line.decode(errors="replace"),
                        )
                        data = json.loads(line[6:].decode("utf-8", errors="replace"))
                        if data is None:
                            break
                        # is this the correct MAC?
                        mac = data.get("network", {}).get("mac", None)
                        addresses = data.get("network", {}).get("addresses", [])
                        if mac and addresses:
                            neighbours[mac] = addresses[0]
                    resp.close()
            except asyncio.TimeoutError:
                logger.debug(
                    "http: read for neighbours on iface %s from %s timed out",
                    interface,
                    self.address,
                )
                continue
            except aiohttp.ClientConnectorError:
                continue

        self._neighbours = neighbours
        logger.debug("http: found neighbours: %s: %s", self.address, neighbours)
        return self._neighbours

    @classmethod
    def get(cls, address):
        node = cls._nodes.get(address)
        if node is None:
            node = cls(address)
            cls._nodes[address] = node
        return node


class ResponddProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        delay = time.monotonic() - pings.get(addr[0], 0.0)
        if delay > POLL_INTERVAL / 10:
            delay = None

        self.transport.sendto(data, YANIC_ADDR)

        try:
            info = json.loads(inflate(data))
        except (zlib.error, ValueError) as exc:
            logger.warning("invalid respondd reply from %s: %s", addr[0], exc)
            return
        if trace:
            trace.write(json.dumps(info, indent=4) + "\n")

        if influx is not None:
            influxdb_wireguard(addr, info)

            if delay is not None:
                influxdb_delay(addr, info, delay)

        logger.debug("datagram received: %s", addr[0])
        # if address[0].endswith('::1'):
        #    if info['nodeinfo']:
        #        for mesh in info['nodeinfo']['network']['mesh'].values():
        #            for macs in mesh['interfaces'].values():
        #                add_direct_macs(macs)
        #    if info['neighbours']:
        #        for neighs in info['neighbours']['batadv'].values():
        #            for node in neighs['neighbours'].keys():
        #                add_meshed_ip(node, mac_to_ipv6(node, address[0]), 'respondd')
        # else:  # indirect response
        if info["nodeinfo"]:
            for mesh in info["nodeinfo"]["network"]["mesh"].values():
                for macs in mesh["interfaces"].values():
                    for mac in macs:
                        add_meshed_ip(mac, addr[0], "respondd", acked=True)

        if node_storage is not None:
            node_storage.queue(info["nodeinfo"])

    def error_received(self, exc):
        # Nodes that are offline have no route to their prefix: expected, no traceback
        if isinstance(exc, OSError) and exc.errno in (
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
        ):
            logger.debug("datagram error received: %s", exc)
            return
        logger.info("datagram error received:", exc_info=exc)


NodeInfo = Dict[str, Any]


class NodeStorage(ABC):
    """Abstract base class for a nodeinfo storage interface."""

    def __init__(self):
        self._prev: Dict[str, NodeInfo] = {}
        self._timestamp: Dict[str, float] = {}
        self._queue: List[NodeInfo] = []

    def queue(self, nodeinfo: NodeInfo):
        self._queue.append(deepcopy(nodeinfo))

    @abstractmethod
    async def write(self, nodeid: str, data: NodeInfo):
        """
        Write a single nodeinfo to the storage backend.
        """
        pass

    async def publish_one(self, nodeinfo: NodeInfo):
        """
        Process a single nodeinfo, calling into 'write()' to store it.
        This method handles deduplication and rate limiting.
        """
        nodeid = nodeinfo["node_id"]

        now = time.time()
        age = now - self._timestamp.get(nodeid, 0)
        if age < 300:
            return
        self._timestamp[nodeid] = now

        prev = self._prev.get(nodeid, {})
        if nodeinfo == prev and age < 3600:
            return
        self._prev[nodeid] = nodeinfo

        data = nodeinfo.copy()
        data["timestamp"] = time.time()

        await self.write(nodeid, data)

    async def publish(self):
        while self._queue:
            await self.publish_one(self._queue.pop(0))


class EtcdNodes(NodeStorage):

    async def write(self, nodeid: str, data: NodeInfo):
        key = "/node/{}".format(nodeid)
        await etcd_client.put(
            key,
            json.dumps(data, indent=2, sort_keys=True),
        )


class NodeList(ABC):
    """Abstract base class for a node list interface, i.e. a source to get the IP addresses for VPN-connected nodes from."""

    @abstractmethod
    async def get_direct_ips(self) -> set[str]:
        """
        Get the set of IP addresses of nodes with VPN uplink.
        """
        pass


class EtcdNodeList(NodeList):
    etcd_prefix: str

    def __init__(self, prefix: str):
        self.etcd_prefix = prefix

    async def get_direct_ips(self) -> set[str]:
        """Fetches IP addresses of nodes with VPN uplink from etcd."""
        from aioetcd3.help import range_prefix

        direct_ips = set()
        start = time.monotonic()
        raw = await etcd_client.range(key_range=range_prefix(self.etcd_prefix))
        logger.info("etcd_client.range took %.2f", time.monotonic() - start)
        for k, v, meta in raw:
            if k.decode("ascii").endswith("/address6"):
                direct_ips.add(v.decode("ascii"))
        return direct_ips


class NetboxNodeList(NodeList):
    api_url: str
    api_key: str
    filter_params: Dict[str, Any]

    def __init__(self, api_url: str, api_key: str, filter_params: Dict[str, Any]):
        self.api_url = api_url
        self.api_key = api_key
        self.filter_params = filter_params

    async def get_direct_ips(self) -> set[str]:
        """Fetches IP addresses of nodes with VPN uplink from a JSON file."""
        direct_ips = set()
        params = self.filter_params.copy()
        params["limit"] = 200
        params["brief"] = 1  # we don't need the full output, just the prefix field

        url = f"{self.api_url}/api/ipam/prefixes/"

        retry = 0
        loop = asyncio.get_event_loop()
        while not loop.is_closed() and url is not None:
            if retry > 3:
                logger.error(
                    "Giving up on NetBox request after %d retries: %s", retry, url
                )
                return direct_ips
            if retry > 0:
                # exponential backoff, but don't wait longer than half the poll interval
                await asyncio.sleep(min(2**retry, POLL_INTERVAL / 2))
            retry += 1

            try:
                async with session.get(
                    url,
                    params=params,
                    headers={"Authorization": f"Token {self.api_key}"},
                    raise_for_status=True,
                ) as resp:
                    data = await resp.json()

                    for node in data.get("results", []):
                        prefix = ipaddress.ip_network(node.get("prefix"))
                        address6 = prefix.network_address + 1
                        direct_ips.add(str(address6))

                    url = data.get("next")
                    params = None  # are embedded in the "next" url
                    retry = 0  # reset retry counter on success for next page

            except asyncio.TimeoutError as e:
                logger.error(
                    "HTTP request timed out to NetBox (retry %d): %s",
                    retry,
                    url,
                    exc_info=e,
                )
                continue  # retry
            except aiohttp.ClientConnectionError as e:
                logger.error(
                    "HTTP connection error to NetBox (retry %d)", retry, exc_info=e
                )
                continue  # retry
            except aiohttp.ClientResponseError as e:
                logger.error(
                    "HTTP response error from NetBox (retry %d)", retry, exc_info=e
                )
                if e.status >= 500:
                    continue  # retry
                return direct_ips  # give up on client errors (4xx etc.)
        return direct_ips


class JsonNodeList(NodeList):
    path: str

    def __init__(self, path: str):
        self.path = path

    async def get_direct_ips(self) -> set[str]:
        """Fetches IP addresses of nodes with VPN uplink from a JSON file."""
        direct_ips = set()
        try:
            with open(self.path, "r") as f:
                data = json.load(f)

            for node in data.get("nodes", []):
                address6 = node.get("address6")
                if address6 is not None:
                    direct_ips.add(address6)
        except Exception as e:
            logger.error("Error reading %s", self.path, exc_info=e)
        return direct_ips


def get_meshed_ips(*, decrement=True, cutoff=0):
    """Return a set of IP addresses of meshed nodes, choosing the most responsive IP address per MAC address.
    Decrement the try counter for selected IPs if 'decrement' is True."""

    meshed_ips = set()
    for mac, ips in meshed_mac_ips.items():
        logger.debug(
            "get_meshed_ips: available IP addresses + tries for MAC %s: %s",
            mac,
            str(ips),
        )
        best = max(ips.values())
        if best < cutoff:
            continue
        selected = random.choice([ip for ip, tries in ips.items() if tries == best])
        if decrement:
            ips[selected] -= 1
        logger.debug("get_meshed_ips: selected %s", selected)
        meshed_ips.add(selected)
    return meshed_ips


async def task_poll_step(transport: asyncio.DatagramTransport):
    """Perform a single poll step, sending Yanic requests to all known direct-connected and meshed nodes."""

    loop = asyncio.get_event_loop()
    start = loop.time()
    nodes = await direct_node_list.get_direct_ips()
    nodes |= get_meshed_ips()
    nodes = sorted(nodes)
    logger.debug("poll: all nodes: %s", str(nodes))
    offset = POLL_INTERVAL / max(len(nodes), 1)
    for i, node in enumerate(nodes):
        logger.debug("poll: node: %s", node)
        await asyncio.sleep(start + i * offset - loop.time())
        pings[node] = time.monotonic()
        transport.sendto(REQUEST, (node, 1001))  # non-blocking


async def task_poll(transport: asyncio.DatagramTransport):
    """Periodically poll all known nodes via Yanic."""

    loop = asyncio.get_event_loop()
    offset = loop.time()
    while not loop.is_closed():
        try:
            await task_poll_step(transport)
        except asyncio.CancelledError:
            break
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc()
        offset += POLL_INTERVAL
        await asyncio.sleep(offset - loop.time())


async def task_prune():
    loop = asyncio.get_event_loop()
    while not loop.is_closed():
        # await asyncio.sleep(PRUNE_INTERVAL)
        await asyncio.sleep(30)
        logger.debug("Pruning unresponsive mesh nodes")
        old = time.monotonic() - PRUNE_INTERVAL
        for ips in meshed_mac_ips.values():
            for ip, tries in list(ips.items()):
                # remove ips which do not respond
                if tries <= 0:
                    del ips[ip]
                # limit maximum for active ips
                elif tries > 15:
                    ips[ip] = 15
        # remove macs without ips
        for mac in [mac for mac, ips in meshed_mac_ips.items() if not ips]:
            del meshed_mac_ips[mac]
            logger.info("Pruned meshed mac with no known IP address %s", mac)
        with open("/tmp/polld-dump.tmp", "w") as dump:
            yaml.dump(meshed_mac_ips, dump)
        os.rename("/tmp/polld-dump.tmp", "/tmp/polld-dump")


async def poll_http_node(address: str, limit: asyncio.Semaphore):
    """Poll one meshed node via HTTP and add its mesh neighbours."""
    loop = asyncio.get_event_loop()
    async with limit:
        start = loop.time()
        try:
            neighbours = await Node.get(address).get_neighbours()
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc()
            return
    if not neighbours:
        logger.debug(
            "poll_http: found no neighbours for %s (%.2f seconds)",
            address,
            loop.time() - start,
        )
        return
    for mac, node_address in neighbours.items():
        add_meshed_ip(mac, node_address, "http")
    logger.debug(
        "poll_http: found %d neighbours for %s (%.2f seconds)",
        len(neighbours),
        address,
        loop.time() - start,
    )


async def task_poll_http():
    """Periodically poll all known meshed nodes via their HTTP interface to get their mesh neighbours."""
    loop = asyncio.get_event_loop()
    limit = asyncio.Semaphore(HTTP_POLL_CONCURRENCY)
    while not loop.is_closed():
        start = loop.time()
        nodes = sorted(get_meshed_ips(decrement=False, cutoff=HTTP_POLL_CUTOFF))
        await asyncio.gather(*(poll_http_node(address, limit) for address in nodes))
        logger.debug(
            "poll_http: polled %d nodes in %.2f seconds",
            len(nodes),
            loop.time() - start,
        )
        await asyncio.sleep(max(0, start + HTTP_POLL_INTERVAL - loop.time()))


async def task_publish_nodes():
    assert (
        node_storage is not None
    ), "Node storage must be initialized for task_publish_nodes"
    loop = asyncio.get_event_loop()

    while not loop.is_closed():
        await asyncio.sleep(15)
        logger.debug("publish_nodes: start new run")
        try:
            await node_storage.publish()
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc()
            continue


async def task_wd():
    """Watchdog task to detect event loop stalls/overload."""

    loop = asyncio.get_event_loop()
    loops = 0
    while not loop.is_closed():
        start = time.monotonic()
        await asyncio.sleep(0.1)
        delay = time.monotonic() - start
        if delay > 0.2:
            logger.debug("unexpected delay of %.2f after %d good loops", delay, loops)
            loops = 0
        else:
            loops += 1


async def task_influxdb_writer():
    loop = asyncio.get_event_loop()
    while not loop.is_closed():
        await asyncio.sleep(1)
        pending = influxdb_queue[:]
        influxdb_queue.clear()
        if not pending:
            continue
        start = time.monotonic()
        try:
            logger.debug("writing %d points to influxdb", len(pending))
            # await loop.run_in_executor(None, influx.write_points, pending)
            await influx.write(pending)
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc()
            continue
        delay = time.monotonic() - start
        logger.debug("wrote %d points to influxdb in %.2f seconds", len(pending), delay)


def add_meshed_ip(mac, ip, source, acked=False):
    # The values come from nodes: accept only literal IP addresses.
    try:
        if not isinstance(mac, str) or not isinstance(ip, str):
            raise ValueError("mac or address is not a string")
        ipaddress.ip_address(ip)
    except ValueError:
        logger.debug("ignoring invalid address %r for mac %s from %s", ip, mac, source)
        return
    ips = meshed_mac_ips.setdefault(mac, {})
    if ip not in ips:
        logger.debug(
            "adding meshed ip %s for mac %s (discovered via %s)", ip, mac, source
        )
    ips[ip] = ips.get(ip, 5) + (2 if acked else 0)


# Upper bound for an inflated respondd reply; real replies are a few tens of KiB.
MAX_INFLATED = 1024 * 1024


def inflate(data):
    decompress = zlib.decompressobj(-zlib.MAX_WBITS)
    inflated = decompress.decompress(data, MAX_INFLATED)
    if decompress.unconsumed_tail:
        raise zlib.error("inflated reply exceeds %d bytes" % MAX_INFLATED)
    inflated += decompress.flush()
    # Node strings (e.g. hostname) can contain cut multi-byte characters
    return inflated.decode(errors="replace")


def mac_to_ipv6(mac, prefix):
    parts = mac.split(":")
    parts.insert(3, "ff")
    parts.insert(4, "fe")
    parts[0] = "%x" % (int(parts[0], 16) ^ 2)
    ipv6 = [prefix.split("::", 1)[0]]
    for i in range(0, len(parts), 2):
        ipv6.append("".join(parts[i : i + 2]))
    return ":".join(ipv6)


trace = None
# trace = open('/tmp/polld-trace', 'w')
influx: Optional[InfluxWriter] = None

node_storage: Optional[NodeStorage] = None
direct_node_list: NodeList


def load_config(config_path: str = DEFAULT_CONFIG_PATH):
    """Load configuration from /etc/polld.yaml and set global variables"""

    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)
            if not config:
                config = {}

            logging.basicConfig(level=logging.INFO)
            if "logging" in config:
                logging_config = config["logging"]
                if isinstance(logging_config, dict):
                    logging.config.dictConfig(logging_config)
                    logger.disabled = False  # loading a config for the root logger disables all already existing loggers, including ours
                    logger.info("Logging configured from config file")
                else:
                    print(
                        "ERROR: logging config must be a mapping, following the schema: https://docs.python.org/3/library/logging.config.html#logging-config-dictschema"
                    )
                    exit(1)

            if "yanic" in config:
                yanic_config = config["yanic"]
                yanic_host = yanic_config.get("host")
                yanic_port = yanic_config.get("port")
                if yanic_host is None or yanic_port is None:
                    logger.error("yanic_addr must have host and port")
                    exit(1)

                global YANIC_ADDR
                YANIC_ADDR = (yanic_host, yanic_port)
                logger.info("Writing to Yanic at %s", str(YANIC_ADDR))
            else:
                logger.error("Missing yanic in config")
                exit(1)

            if "listen" in config:
                listen_config = config["listen"]
                listen_port = None
                if isinstance(listen_config, dict):
                    listen_port = listen_config.get("port")
                if type(listen_port) is not int or not 0 <= listen_port <= 65535:
                    logger.error("listen must have a port between 0 and 65535")
                    exit(1)

                global LISTEN_PORT
                LISTEN_PORT = listen_port

            if "respondd_topics" in config:
                global RESPONDD_TOPICS, REQUEST
                RESPONDD_TOPICS = config["respondd_topics"]
                if not isinstance(RESPONDD_TOPICS, list):
                    logger.error("respondd_topics must be a list")
                    exit(1)
                REQUEST = f"GET {" ".join(RESPONDD_TOPICS)}".encode("ascii")

            if "node_list" in config:
                global direct_node_list
                node_list_config = config["node_list"]

                if "etcd" in node_list_config:
                    if not "prefix" in node_list_config["etcd"]:
                        logger.error("etcd config must have a prefix")
                        exit(1)
                    etcd_prefix = node_list_config["etcd"]["prefix"]
                    direct_node_list = EtcdNodeList(etcd_prefix)

                    logger.info(
                        "Using etcd as node list source with prefix %s", etcd_prefix
                    )

                    # TODO move into a separate config section with configurable etcd storage prefix
                    global node_storage
                    node_storage = EtcdNodes()

                elif "netbox" in node_list_config:
                    netbox_config = node_list_config["netbox"]
                    if not isinstance(netbox_config, dict):
                        logger.error("netbox must be a mapping")
                        exit(1)
                    if (
                        not "url" in netbox_config
                        or not "api_key" in netbox_config
                        or not "filter" in netbox_config
                    ):
                        logger.error(
                            "netbox config must have a url, api_key and filter"
                        )
                        exit(1)

                    direct_node_list = NetboxNodeList(
                        api_url=netbox_config["url"],
                        api_key=netbox_config["api_key"],
                        filter_params=netbox_config["filter"],
                    )

                    logger.info(
                        "Using NetBox as node list source with URL '%s' and filter '%s'",
                        str(netbox_config["url"]),
                        str(
                            netbox_config["filter"],
                        ),
                    )

                elif "jsonfile" in node_list_config:
                    jsonfile_config = node_list_config["jsonfile"]
                    if not isinstance(jsonfile_config, dict):
                        logger.error("jsonfile must be a mapping")
                        exit(1)
                    path = jsonfile_config.get("path")
                    if not path:
                        logger.error("jsonfile config must have a path")
                        exit(1)
                    direct_node_list = JsonNodeList(path)

                    logger.info("Using JSON-file as node list source at '%s'", path)

            if "influx" in config:
                influx_config = config["influx"]
                if not isinstance(influx_config, dict):
                    logger.error("influx must be a mapping")
                    exit(1)
                if influx_config.get("enabled", False):
                    connection_type = influx_config.get("connection_type", "socket")
                    connection_string = influx_config.get(
                        "endpoint", "/run/influxdb/influxdb.sock"
                    )
                    database = influx_config.get("database")
                    if database is None:
                        logger.error("influx config must have a database name")
                        exit(1)

                    global influx

                    if connection_type == "socket":
                        influx = InfluxWriter(
                            "http://localhost/write",
                            database,
                            unix_socket=connection_string,
                        )
                    elif connection_type == "http":
                        connection_url = urlparse(connection_string)

                        influx = InfluxWriter(
                            connection_url._replace(path="/write").geturl(),
                            database,
                            username=influx_config.get("username"),
                            password=influx_config.get("password"),
                        )
                    else:
                        logger.error(
                            "Unknown connection type %s for influx", connection_type
                        )
                        exit(1)


def main():
    config_path = DEFAULT_CONFIG_PATH
    if len(sys.argv) > 1:
        config_path = sys.argv[1]
    load_config(config_path)

    global meshed_mac_ips
    try:
        with open("/tmp/polld-dump", "r+") as dump:
            meshed_mac_ips = yaml.load(dump, Loader=yaml.SafeLoader)
        logger.info("loaded /tmp/polld-dump with %d entries", len(meshed_mac_ips))
    except Exception as e:
        logger.error("could not load /tmp/polld-dump", exc_info=e)

    if not meshed_mac_ips:
        meshed_mac_ips = dict()

    if node_storage is not None:
        global etcd_client
        from ffbstools.etcd import etcd_client

    loop = asyncio.new_event_loop()

    timeout = aiohttp.ClientTimeout(total=30, connect=20)
    global session
    async def create_session():
        return aiohttp.ClientSession(timeout=timeout)

    session = loop.run_until_complete(create_session())

    listen = loop.create_datagram_endpoint(
        ResponddProtocol, local_addr=("::", LISTEN_PORT)
    )
    transport, protocol = loop.run_until_complete(listen)
    loop.create_task(task_poll(transport))
    loop.create_task(task_prune())
    loop.create_task(task_poll_http())
    loop.create_task(task_wd())
    if influx is not None:
        loop.create_task(task_influxdb_writer())
    if node_storage is not None:
        loop.create_task(task_publish_nodes())

    try:
        loop.run_forever()
    except KeyboardInterrupt:
        pass

    loop.run_until_complete(session.close())
    if influx is not None:
        loop.run_until_complete(influx.close())
    transport.close()
    loop.close()


if __name__ == "__main__":
    main()
