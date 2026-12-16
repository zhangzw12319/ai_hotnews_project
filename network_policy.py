"""Opt-in home LAN only. A network match is not proof of device identity."""
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess


PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
UNAVAILABLE = "无法确认家庭网络。请检查物理网卡、家庭网络连接和本机 IPv4 地址。"

# No caller-provided text enters PowerShell. Profile names and hardware identifiers
# are hashed locally before leaving the child process. Never query a remote host.
_PROBE = r"""
$ErrorActionPreference = 'Stop'
function Read-NetworkTable($table, $filter) {
    Get-CimInstance -Namespace root/StandardCimv2 -ClassName "MSFT_$table" -Filter $filter
}
$cards = Read-NetworkTable NetAdapter 'HardwareInterface=TRUE AND Virtual=FALSE AND InterfaceOperationalStatus=1'
$interfaces = Read-NetworkTable NetIPInterface 'AddressFamily=2 AND WeakHostReceive=0 AND ConnectionState=1'
$ips = Read-NetworkTable NetIPAddress 'AddressFamily=2'
$routes = Read-NetworkTable NetRoute "DestinationPrefix='0.0.0.0/0'"
$neighbors = Read-NetworkTable NetNeighbor 'AddressFamily=2'
$profiles = Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetConnectionProfile
$sha = [Security.Cryptography.SHA256]::Create()
$lan = foreach ($card in $cards) {
    $i = $card.InterfaceIndex
    if ($card.InterfaceType -notin 6,71 -or !$card.InterfaceGuid -or $i -notin $interfaces.InterfaceIndex) { continue }
    $p = @($profiles | Where-Object InterfaceIndex -eq $i)
    $gw = @($routes | Where-Object InterfaceIndex -eq $i)
    if ($p.Count -ne 1 -or !$p[0].InstanceID -or !$p[0].Name -or $gw.Count -ne 1) { continue }
    $router = $gw[0].NextHop
    $peer = @($neighbors | Where-Object {
        $_.InterfaceIndex -eq $i -and $_.IPAddress -eq $router -and $_.State -in 2,3,4,5,6
    })
    if ($peer.Count -ne 1) { continue }
    $mac = $peer[0].LinkLayerAddress
    if ($mac -notmatch '^[0-9a-f][02468ace](-[0-9a-f]{2}){5}$' -or $mac -eq '00-00-00-00-00-00') { continue }
    $id = ConvertTo-Json -Compress -InputObject @($card.InterfaceGuid, $p[0].InstanceID, $p[0].Name, $router, $mac)
    $digest = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($id))).Replace('-','')
    foreach ($ip in $ips) {
        if ($ip.InterfaceIndex -eq $i -and $ip.AddressState -eq 4 -and !$ip.SkipAsSource) {
            @{index=$i; address=$ip.IPAddress; prefix=$ip.PrefixLength; gateway=$router; digest=$digest}
        }
    }
}
@{local=@($ips.IPAddress); lan=@($lan)} | ConvertTo-Json -Compress -Depth 4
"""


def _snapshot():
    if os.name != "nt":
        raise ValueError(UNAVAILABLE)
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(
        [str(shell), "-NoProfile", "-NonInteractive", "-Command", _PROBE],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=6,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return json.loads(result.stdout)


def _private(value):
    if isinstance(value, str):
        try:
            ip = ipaddress.IPv4Address(value)
            if any(ip in block for block in PRIVATE):
                return ip
        except ValueError:
            pass
    raise ValueError("请填写单个家庭局域网 IPv4 地址，不能使用网段、通配符或 VPN 地址。")


def _route(ip):
    """Also reject a more specific VPN or other interface route to a client."""
    index = ctypes.c_uint32()
    target = ctypes.c_uint32.from_buffer_copy(ip.packed)
    if ctypes.windll.iphlpapi.GetBestInterface(target, ctypes.byref(index)):
        raise ValueError(UNAVAILABLE)
    return index.value


def _home(wanted=None):
    try:
        state = _snapshot()
        local = state["local"]
        card, = [c for c in state["lan"] if wanted is None or c["address"] == wanted]
        address = _private(card["address"])
        gateway = _private(card["gateway"])
        network = ipaddress.IPv4Network((address, card["prefix"]), strict=False)
        if (not isinstance(local, list) or local.count(str(address)) != 1
                or str(gateway) in local or not network.network_address < gateway < network.broadcast_address
                or not network.network_address < address < network.broadcast_address
                or not any(network.subnet_of(block) for block in PRIVATE)
                or not re.fullmatch("[A-F0-9]{64}", card["digest"])
                or _route(gateway) != card["index"]):
            raise ValueError
        return card, network, local
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        raise ValueError(UNAVAILABLE) from None


def suggested_address() -> str:
    """Suggest only an unambiguous address. This never grants access."""
    try:
        return _home()[0]["address"]
    except ValueError:
        return ""


def enroll(address: str, clients: list[str]) -> str:
    _private(address)
    if not isinstance(clients, list) or not clients:
        raise ValueError("请明确指定至少一个允许免登录的家庭设备 IPv4 地址。")
    allowed = [_private(value) for value in clients]
    card, network, local = _home(address)
    for client in allowed:
        if (str(client) in local or str(client) == card["gateway"]
                or not network.network_address < client < network.broadcast_address):
            raise ValueError("仅允许同一家庭网段中的设备，不能填写本机、网关、网络或广播地址。")
        try:
            if _route(client) != card["index"]:
                raise ValueError("该设备的连接未经过所选家庭网卡。")
        except OSError:
            raise ValueError(UNAVAILABLE) from None
    identity = [card["digest"], str(network), address, sorted(clients)]
    return hashlib.sha256(json.dumps(identity).encode("ascii")).hexdigest()


def matches(address: str, clients: list[str], fingerprint: str) -> bool:
    try:
        return isinstance(fingerprint, str) and hmac.compare_digest(fingerprint, enroll(address, clients))
    except (ValueError, TypeError):
        return False
