#!/usr/bin/env python3
"""
raw_packet_engine.py - Elite Raw Packet Crafting Engine
=========================================================
Provides packet-level control for advanced scanning techniques:
- SYN scan (half-open stealth)
- FIN/NULL/XMAS scans (firewall evasion)
- ACK scan (firewall mapping)
- Idle/Zombie scan (IPID-based, truly anonymous)
- Custom fragmentation
- Decoy source IPs
- Per-packet TTL control
- Payload randomization

Requires: Administrator/root privileges for raw sockets
"""

import socket
import struct
import random
import time
import threading
import ipaddress
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import os
import sys

# Check for admin privileges
def is_admin() -> bool:
    try:
        if sys.platform == 'win32':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except:
        return False


class ScanType(Enum):
    """Available scan types"""
    SYN = "syn"           # Half-open stealth scan
    FIN = "fin"           # FIN scan - no flags except FIN
    NULL = "null"         # NULL scan - no flags at all
    XMAS = "xmas"         # XMAS scan - FIN+PSH+URG (lit up like a tree)
    ACK = "ack"           # ACK scan - firewall mapping
    WINDOW = "window"     # Window scan - RST window size analysis
    MAIMON = "maimon"     # Maimon scan - FIN+ACK
    IDLE = "idle"         # IPID-based zombie scan
    UDP = "udp"           # UDP scan
    CONNECT = "connect"   # Full TCP connect (fallback)


class PortState(Enum):
    """Port states"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNFILTERED = "unfiltered"
    OPEN_FILTERED = "open|filtered"
    CLOSED_FILTERED = "closed|filtered"


@dataclass
class PacketConfig:
    """Configuration for packet crafting"""
    source_ip: Optional[str] = None      # None = real IP
    source_port: int = 0                  # 0 = random ephemeral
    ttl: int = 64                         # Time to live
    fragment: bool = False                # Enable fragmentation
    fragment_size: int = 8                # Fragment MTU
    window_size: int = 65535              # TCP window
    mss: int = 1460                       # Max segment size
    df_bit: bool = True                   # Don't fragment bit
    urgent_ptr: int = 0                   # Urgent pointer
    options: bytes = b''                  # TCP options
    payload: bytes = b''                  # Packet payload


@dataclass
class ScanResult:
    """Result of a port scan"""
    target: str
    port: int
    state: PortState
    scan_type: ScanType
    response_flags: str = ""
    ttl_received: int = 0
    window_size: int = 0
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class IdleScanInfo:
    """Information for idle/zombie scanning"""
    zombie_ip: str
    zombie_port: int = 80
    initial_ipid: int = 0
    ipid_increment: int = 0
    predictable: bool = False


class IPHeader:
    """IP Header builder"""

    @staticmethod
    def build(src_ip: str, dst_ip: str, protocol: int = 6,
              ttl: int = 64, identification: int = None,
              df_bit: bool = True, fragment_offset: int = 0,
              payload_len: int = 0) -> bytes:
        """
        Build an IP header

        Protocol: 6 = TCP, 17 = UDP, 1 = ICMP
        """
        version_ihl = (4 << 4) | 5  # IPv4, 5 words (20 bytes)
        tos = 0
        total_length = 20 + payload_len

        if identification is None:
            identification = random.randint(1, 65535)

        # Flags and fragment offset
        # Bit 0: Reserved (0)
        # Bit 1: DF (Don't Fragment)
        # Bit 2: MF (More Fragments)
        flags = 0
        if df_bit:
            flags |= 0x4000  # DF bit
        flags_frag = flags | (fragment_offset & 0x1FFF)

        header_checksum = 0  # Will be calculated by kernel or manually

        src_packed = socket.inet_aton(src_ip)
        dst_packed = socket.inet_aton(dst_ip)

        # Build header without checksum
        header = struct.pack(
            '!BBHHHBBH4s4s',
            version_ihl,       # Version + IHL
            tos,               # Type of Service
            total_length,      # Total Length
            identification,    # Identification
            flags_frag,        # Flags + Fragment Offset
            ttl,               # TTL
            protocol,          # Protocol
            header_checksum,   # Checksum (initially 0)
            src_packed,        # Source IP
            dst_packed         # Destination IP
        )

        # Calculate checksum
        checksum = IPHeader.checksum(header)

        # Rebuild with correct checksum
        header = struct.pack(
            '!BBHHHBBH4s4s',
            version_ihl, tos, total_length, identification,
            flags_frag, ttl, protocol, checksum,
            src_packed, dst_packed
        )

        return header

    @staticmethod
    def checksum(data: bytes) -> int:
        """Calculate IP/TCP checksum"""
        if len(data) % 2:
            data += b'\x00'

        s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
        s = (s >> 16) + (s & 0xFFFF)
        s += s >> 16
        return ~s & 0xFFFF


class TCPHeader:
    """TCP Header builder with full flag control"""

    # TCP Flags
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20
    ECE = 0x40
    CWR = 0x80

    @staticmethod
    def build(src_port: int, dst_port: int, flags: int,
              seq_num: int = None, ack_num: int = 0,
              window: int = 65535, urgent_ptr: int = 0,
              options: bytes = b'', payload: bytes = b'',
              src_ip: str = None, dst_ip: str = None) -> bytes:
        """
        Build a TCP header with specified flags

        Flags:
            SYN = 0x02, FIN = 0x01, RST = 0x04,
            PSH = 0x08, ACK = 0x10, URG = 0x20
        """
        if seq_num is None:
            seq_num = random.randint(0, 0xFFFFFFFF)

        # Data offset (header length in 32-bit words)
        # Minimum is 5 (20 bytes), max is 15 (60 bytes)
        options_len = len(options)
        if options_len % 4:
            # Pad options to 4-byte boundary
            options += b'\x00' * (4 - (options_len % 4))
            options_len = len(options)

        data_offset = (5 + options_len // 4) << 4
        reserved = 0

        # Build header without checksum
        tcp_header = struct.pack(
            '!HHIIBBHHH',
            src_port,          # Source Port
            dst_port,          # Destination Port
            seq_num,           # Sequence Number
            ack_num,           # Acknowledgment Number
            data_offset,       # Data Offset + Reserved
            flags,             # Flags
            window,            # Window Size
            0,                 # Checksum (placeholder)
            urgent_ptr         # Urgent Pointer
        )

        tcp_header += options

        # Calculate checksum with pseudo-header
        if src_ip and dst_ip:
            checksum = TCPHeader.calculate_checksum(
                src_ip, dst_ip, tcp_header, payload
            )
            # Rebuild with checksum
            tcp_header = struct.pack(
                '!HHIIBBHHH',
                src_port, dst_port, seq_num, ack_num,
                data_offset, flags, window, checksum, urgent_ptr
            ) + options

        return tcp_header

    @staticmethod
    def calculate_checksum(src_ip: str, dst_ip: str,
                          tcp_header: bytes, payload: bytes = b'') -> int:
        """Calculate TCP checksum with pseudo-header"""
        # Pseudo-header
        src_packed = socket.inet_aton(src_ip)
        dst_packed = socket.inet_aton(dst_ip)

        tcp_length = len(tcp_header) + len(payload)

        pseudo_header = struct.pack(
            '!4s4sBBH',
            src_packed,     # Source IP
            dst_packed,     # Destination IP
            0,              # Reserved
            6,              # Protocol (TCP)
            tcp_length      # TCP Length
        )

        data = pseudo_header + tcp_header + payload
        return IPHeader.checksum(data)

    @staticmethod
    def parse_flags(flags: int) -> str:
        """Parse TCP flags into human-readable string"""
        flag_names = []
        if flags & TCPHeader.FIN: flag_names.append('F')
        if flags & TCPHeader.SYN: flag_names.append('S')
        if flags & TCPHeader.RST: flag_names.append('R')
        if flags & TCPHeader.PSH: flag_names.append('P')
        if flags & TCPHeader.ACK: flag_names.append('A')
        if flags & TCPHeader.URG: flag_names.append('U')
        if flags & TCPHeader.ECE: flag_names.append('E')
        if flags & TCPHeader.CWR: flag_names.append('C')
        return ''.join(flag_names) if flag_names else '-'


class UDPHeader:
    """UDP Header builder"""

    @staticmethod
    def build(src_port: int, dst_port: int, payload: bytes = b'',
              src_ip: str = None, dst_ip: str = None) -> bytes:
        """Build a UDP header"""
        length = 8 + len(payload)  # UDP header is 8 bytes

        # Build without checksum first
        udp_header = struct.pack(
            '!HHHH',
            src_port,
            dst_port,
            length,
            0  # Checksum placeholder
        )

        # Calculate checksum with pseudo-header
        if src_ip and dst_ip:
            checksum = UDPHeader.calculate_checksum(
                src_ip, dst_ip, udp_header, payload
            )
            udp_header = struct.pack(
                '!HHHH',
                src_port, dst_port, length, checksum
            )

        return udp_header

    @staticmethod
    def calculate_checksum(src_ip: str, dst_ip: str,
                          udp_header: bytes, payload: bytes = b'') -> int:
        """Calculate UDP checksum"""
        src_packed = socket.inet_aton(src_ip)
        dst_packed = socket.inet_aton(dst_ip)

        udp_length = len(udp_header) + len(payload)

        pseudo_header = struct.pack(
            '!4s4sBBH',
            src_packed, dst_packed, 0, 17, udp_length
        )

        data = pseudo_header + udp_header + payload
        checksum = IPHeader.checksum(data)
        return checksum if checksum else 0xFFFF


class ICMPHeader:
    """ICMP Header builder for OS fingerprinting"""

    ECHO_REQUEST = 8
    ECHO_REPLY = 0
    TIMESTAMP_REQUEST = 13
    TIMESTAMP_REPLY = 14

    @staticmethod
    def build_echo(identifier: int = None, sequence: int = 1,
                   payload: bytes = b'') -> bytes:
        """Build ICMP echo request"""
        if identifier is None:
            identifier = random.randint(1, 65535)

        header = struct.pack(
            '!BBHHH',
            ICMPHeader.ECHO_REQUEST,  # Type
            0,                         # Code
            0,                         # Checksum placeholder
            identifier,
            sequence
        )

        packet = header + payload
        checksum = IPHeader.checksum(packet)

        header = struct.pack(
            '!BBHHH',
            ICMPHeader.ECHO_REQUEST, 0, checksum, identifier, sequence
        )

        return header + payload

    @staticmethod
    def build_timestamp(identifier: int = None, sequence: int = 1) -> bytes:
        """Build ICMP timestamp request for OS fingerprinting"""
        if identifier is None:
            identifier = random.randint(1, 65535)

        # Originate timestamp (current time in ms since midnight UTC)
        now = datetime.utcnow()
        ms_since_midnight = (now.hour * 3600 + now.minute * 60 + now.second) * 1000

        header = struct.pack(
            '!BBHHH',
            ICMPHeader.TIMESTAMP_REQUEST, 0, 0, identifier, sequence
        )
        timestamps = struct.pack('!III', ms_since_midnight, 0, 0)

        packet = header + timestamps
        checksum = IPHeader.checksum(packet)

        header = struct.pack(
            '!BBHHH',
            ICMPHeader.TIMESTAMP_REQUEST, 0, checksum, identifier, sequence
        )

        return header + timestamps


class RawPacketEngine:
    """
    Elite raw packet crafting engine for advanced scanning

    Features:
    - SYN/FIN/NULL/XMAS/ACK/Window/Maimon scans
    - Idle (zombie) scanning with IPID analysis
    - IP spoofing and decoys
    - Packet fragmentation
    - Custom TTL per packet
    - OS fingerprint probing
    """

    def __init__(self):
        self.results: List[ScanResult] = []
        self.lock = threading.Lock()
        self.timeout = 3.0
        self.retries = 2
        self.delay_range = (0.01, 0.1)  # Random delay between packets
        self.decoys: List[str] = []
        self.spoof_ip: Optional[str] = None
        self._sock = None
        self._recv_sock = None
        self.admin_mode = is_admin()

        # IPID tracking for idle scan
        self.ipid_cache: Dict[str, List[int]] = {}

        # Statistics
        self.stats = {
            'packets_sent': 0,
            'packets_received': 0,
            'ports_open': 0,
            'ports_closed': 0,
            'ports_filtered': 0
        }

    def _create_raw_socket(self, protocol: int = socket.IPPROTO_RAW) -> socket.socket:
        """Create a raw socket with IP_HDRINCL"""
        try:
            if sys.platform == 'win32':
                # Windows raw socket
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            else:
                # Linux/Unix raw socket
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

            sock.settimeout(self.timeout)
            return sock
        except PermissionError:
            raise PermissionError("Raw sockets require administrator/root privileges")
        except Exception as e:
            raise RuntimeError(f"Failed to create raw socket: {e}")

    def _create_recv_socket(self) -> socket.socket:
        """Create socket for receiving responses"""
        try:
            if sys.platform == 'win32':
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(self.timeout)
            return sock
        except Exception as e:
            raise RuntimeError(f"Failed to create receive socket: {e}")

    def _get_local_ip(self) -> str:
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return '127.0.0.1'

    def _random_source_port(self) -> int:
        """Generate random ephemeral source port"""
        return random.randint(49152, 65535)

    def _random_delay(self):
        """Apply random delay between packets"""
        time.sleep(random.uniform(*self.delay_range))

    def set_decoys(self, decoys: List[str]):
        """Set decoy IP addresses for scan obfuscation"""
        self.decoys = [ip for ip in decoys if self._validate_ip(ip)]

    def set_spoof_ip(self, ip: str):
        """Set spoofed source IP (responses won't come back to you)"""
        if self._validate_ip(ip):
            self.spoof_ip = ip

    def _validate_ip(self, ip: str) -> bool:
        """Validate IP address"""
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False

    def _build_packet(self, target: str, port: int, scan_type: ScanType,
                     config: PacketConfig = None) -> bytes:
        """Build a complete packet for the specified scan type"""
        if config is None:
            config = PacketConfig()

        src_ip = config.source_ip or self.spoof_ip or self._get_local_ip()
        src_port = config.source_port or self._random_source_port()

        # Determine TCP flags based on scan type
        flags = 0
        if scan_type == ScanType.SYN:
            flags = TCPHeader.SYN
        elif scan_type == ScanType.FIN:
            flags = TCPHeader.FIN
        elif scan_type == ScanType.NULL:
            flags = 0  # No flags
        elif scan_type == ScanType.XMAS:
            flags = TCPHeader.FIN | TCPHeader.PSH | TCPHeader.URG
        elif scan_type == ScanType.ACK:
            flags = TCPHeader.ACK
        elif scan_type == ScanType.WINDOW:
            flags = TCPHeader.ACK
        elif scan_type == ScanType.MAIMON:
            flags = TCPHeader.FIN | TCPHeader.ACK

        # Build TCP header
        tcp_header = TCPHeader.build(
            src_port=src_port,
            dst_port=port,
            flags=flags,
            window=config.window_size,
            urgent_ptr=config.urgent_ptr,
            options=config.options,
            payload=config.payload,
            src_ip=src_ip,
            dst_ip=target
        )

        # Build IP header
        ip_header = IPHeader.build(
            src_ip=src_ip,
            dst_ip=target,
            protocol=6,  # TCP
            ttl=config.ttl,
            df_bit=config.df_bit,
            payload_len=len(tcp_header) + len(config.payload)
        )

        return ip_header + tcp_header + config.payload

    def _send_packet(self, packet: bytes, target: str) -> bool:
        """Send raw packet"""
        try:
            if self._sock is None:
                self._sock = self._create_raw_socket()

            self._sock.sendto(packet, (target, 0))
            self.stats['packets_sent'] += 1
            return True
        except Exception as e:
            return False

    def _receive_response(self, target: str, port: int,
                          timeout: float = None) -> Optional[Tuple[bytes, str]]:
        """Receive and parse response packet"""
        if timeout is None:
            timeout = self.timeout

        try:
            if self._recv_sock is None:
                self._recv_sock = self._create_recv_socket()

            self._recv_sock.settimeout(timeout)
            start_time = time.time()

            while time.time() - start_time < timeout:
                try:
                    data, addr = self._recv_sock.recvfrom(65535)

                    # Parse IP header
                    ip_header = data[:20]
                    iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

                    src_ip = socket.inet_ntoa(iph[8])
                    protocol = iph[6]

                    if src_ip == target and protocol == 6:  # TCP
                        self.stats['packets_received'] += 1
                        return (data, src_ip)
                except socket.timeout:
                    break

            return None
        except Exception as e:
            return None

    def _analyze_response(self, response: bytes, scan_type: ScanType,
                          port: int) -> Tuple[PortState, str, int, int]:
        """
        Analyze response packet to determine port state

        Returns: (state, flags_str, ttl, window_size)
        """
        if response is None:
            # No response - interpret based on scan type
            if scan_type in [ScanType.SYN, ScanType.ACK, ScanType.WINDOW]:
                return (PortState.FILTERED, "", 0, 0)
            else:  # FIN, NULL, XMAS, MAIMON
                return (PortState.OPEN_FILTERED, "", 0, 0)

        # Parse IP header
        ip_header = response[:20]
        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
        ttl = iph[5]

        # Parse TCP header (starts at offset 20)
        tcp_header = response[20:40]
        tcph = struct.unpack('!HHIIBBHHH', tcp_header)

        dst_port = tcph[0]  # Source port in response = our dest port
        flags = tcph[5]
        window = tcph[6]

        flags_str = TCPHeader.parse_flags(flags)

        # Analyze flags to determine port state
        has_syn = flags & TCPHeader.SYN
        has_ack = flags & TCPHeader.ACK
        has_rst = flags & TCPHeader.RST

        if scan_type == ScanType.SYN:
            if has_syn and has_ack:
                return (PortState.OPEN, flags_str, ttl, window)
            elif has_rst:
                return (PortState.CLOSED, flags_str, ttl, window)

        elif scan_type == ScanType.ACK:
            if has_rst:
                return (PortState.UNFILTERED, flags_str, ttl, window)
            else:
                return (PortState.FILTERED, flags_str, ttl, window)

        elif scan_type == ScanType.WINDOW:
            if has_rst:
                # Analyze RST window size
                if window > 0:
                    return (PortState.OPEN, flags_str, ttl, window)
                else:
                    return (PortState.CLOSED, flags_str, ttl, window)

        elif scan_type in [ScanType.FIN, ScanType.NULL, ScanType.XMAS, ScanType.MAIMON]:
            if has_rst:
                return (PortState.CLOSED, flags_str, ttl, window)
            # No RST means open|filtered

        return (PortState.FILTERED, flags_str, ttl, window)

    def syn_scan(self, target: str, ports: List[int],
                 config: PacketConfig = None) -> List[ScanResult]:
        """
        SYN (Half-Open) Scan

        Stealthiest TCP scan - doesn't complete handshake
        SYN → SYN/ACK = Open
        SYN → RST = Closed
        SYN → (no response) = Filtered
        """
        return self._scan_ports(target, ports, ScanType.SYN, config)

    def fin_scan(self, target: str, ports: List[int],
                 config: PacketConfig = None) -> List[ScanResult]:
        """
        FIN Scan

        Sends FIN flag - exploits RFC 793 loophole
        FIN → (no response) = Open|Filtered
        FIN → RST = Closed
        """
        return self._scan_ports(target, ports, ScanType.FIN, config)

    def null_scan(self, target: str, ports: List[int],
                  config: PacketConfig = None) -> List[ScanResult]:
        """
        NULL Scan

        Sends packet with no flags set
        NULL → (no response) = Open|Filtered
        NULL → RST = Closed
        """
        return self._scan_ports(target, ports, ScanType.NULL, config)

    def xmas_scan(self, target: str, ports: List[int],
                  config: PacketConfig = None) -> List[ScanResult]:
        """
        XMAS Scan

        Sends FIN+PSH+URG flags (lit up like a Christmas tree)
        XMAS → (no response) = Open|Filtered
        XMAS → RST = Closed
        """
        return self._scan_ports(target, ports, ScanType.XMAS, config)

    def ack_scan(self, target: str, ports: List[int],
                 config: PacketConfig = None) -> List[ScanResult]:
        """
        ACK Scan (Firewall Mapping)

        Determines firewall rulesets, not port state
        ACK → RST = Unfiltered (no firewall)
        ACK → (no response) = Filtered (firewall blocking)
        """
        return self._scan_ports(target, ports, ScanType.ACK, config)

    def window_scan(self, target: str, ports: List[int],
                    config: PacketConfig = None) -> List[ScanResult]:
        """
        Window Scan

        Like ACK scan but examines RST window field
        Some systems return positive window for open ports
        """
        return self._scan_ports(target, ports, ScanType.WINDOW, config)

    def maimon_scan(self, target: str, ports: List[int],
                    config: PacketConfig = None) -> List[ScanResult]:
        """
        Maimon Scan

        Sends FIN+ACK - named after Uriel Maimon
        Works on some BSD-derived systems
        """
        return self._scan_ports(target, ports, ScanType.MAIMON, config)

    def _scan_ports(self, target: str, ports: List[int],
                    scan_type: ScanType, config: PacketConfig = None) -> List[ScanResult]:
        """Core scanning logic for all TCP scan types"""
        results = []

        if not self.admin_mode:
            # Fallback to connect scan
            return self._connect_scan_fallback(target, ports)

        for port in ports:
            # Send with decoys if configured
            ips_to_scan = self.decoys + [None]  # None = real source
            random.shuffle(ips_to_scan)

            for decoy_ip in ips_to_scan:
                cfg = config or PacketConfig()
                if decoy_ip:
                    cfg.source_ip = decoy_ip

                packet = self._build_packet(target, port, scan_type, cfg)
                self._send_packet(packet, target)
                self._random_delay()

            # Receive response (only for real source)
            response = self._receive_response(target, port)

            if response:
                state, flags, ttl, window = self._analyze_response(
                    response[0], scan_type, port
                )
            else:
                state, flags, ttl, window = self._analyze_response(
                    None, scan_type, port
                )

            result = ScanResult(
                target=target,
                port=port,
                state=state,
                scan_type=scan_type,
                response_flags=flags,
                ttl_received=ttl,
                window_size=window,
                reason=f"{scan_type.value} scan"
            )

            results.append(result)

            # Update stats
            if state == PortState.OPEN:
                self.stats['ports_open'] += 1
            elif state == PortState.CLOSED:
                self.stats['ports_closed'] += 1
            else:
                self.stats['ports_filtered'] += 1

        return results

    def idle_scan(self, target: str, ports: List[int],
                  zombie: IdleScanInfo) -> List[ScanResult]:
        """
        Idle/Zombie Scan (IPID-based)

        Truly anonymous scanning using a zombie host's IPID sequence

        1. Probe zombie for IPID
        2. Send spoofed SYN to target (from zombie IP)
        3. Probe zombie again
        4. If IPID increased by 2: port open (zombie sent RST)
           If IPID increased by 1: port closed/filtered

        Requires: Predictable IPID zombie (rare in modern systems)
        """
        results = []

        if not self.admin_mode:
            raise PermissionError("Idle scan requires admin privileges")

        # First, verify zombie has predictable IPID
        if not self._check_zombie_ipid(zombie):
            raise ValueError(f"Zombie {zombie.zombie_ip} does not have predictable IPID")

        for port in ports:
            # Step 1: Get initial zombie IPID
            ipid1 = self._probe_zombie_ipid(zombie)
            if ipid1 is None:
                continue

            # Step 2: Send spoofed SYN to target
            config = PacketConfig(source_ip=zombie.zombie_ip)
            packet = self._build_packet(target, port, ScanType.SYN, config)
            self._send_packet(packet, target)

            # Wait for zombie to receive RST (if port open)
            time.sleep(0.5)

            # Step 3: Get final zombie IPID
            ipid2 = self._probe_zombie_ipid(zombie)
            if ipid2 is None:
                continue

            # Step 4: Analyze IPID increment
            increment = (ipid2 - ipid1) & 0xFFFF  # Handle wraparound

            if increment == 2:
                # Target sent SYN/ACK, zombie sent RST
                state = PortState.OPEN
            elif increment == 1:
                # No response from target (closed or filtered)
                state = PortState.CLOSED_FILTERED
            else:
                # Unexpected - zombie might be too busy
                state = PortState.FILTERED

            results.append(ScanResult(
                target=target,
                port=port,
                state=state,
                scan_type=ScanType.IDLE,
                reason=f"IPID increment: {increment}"
            ))

        return results

    def _check_zombie_ipid(self, zombie: IdleScanInfo) -> bool:
        """Check if zombie has predictable IPID"""
        ipids = []

        for _ in range(6):
            ipid = self._probe_zombie_ipid(zombie)
            if ipid is not None:
                ipids.append(ipid)
            time.sleep(0.1)

        if len(ipids) < 4:
            return False

        # Check for sequential increments
        increments = [ipids[i+1] - ipids[i] for i in range(len(ipids)-1)]

        # Predictable if increments are consistent (1 or 2)
        avg_increment = sum(increments) / len(increments)
        zombie.ipid_increment = int(avg_increment)
        zombie.predictable = all(0 < inc < 10 for inc in increments)

        return zombie.predictable

    def _probe_zombie_ipid(self, zombie: IdleScanInfo) -> Optional[int]:
        """Probe zombie host to get current IPID"""
        # Send SYN/ACK to zombie (will respond with RST containing IPID)
        config = PacketConfig()
        config.source_port = self._random_source_port()

        tcp_header = TCPHeader.build(
            src_port=config.source_port,
            dst_port=zombie.zombie_port,
            flags=TCPHeader.SYN | TCPHeader.ACK,
            src_ip=self._get_local_ip(),
            dst_ip=zombie.zombie_ip
        )

        ip_header = IPHeader.build(
            src_ip=self._get_local_ip(),
            dst_ip=zombie.zombie_ip,
            ttl=64,
            payload_len=len(tcp_header)
        )

        packet = ip_header + tcp_header
        self._send_packet(packet, zombie.zombie_ip)

        # Receive RST response
        response = self._receive_response(zombie.zombie_ip, zombie.zombie_port)

        if response:
            # Extract IPID from IP header
            ip_header_data = response[0][:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header_data)
            ipid = iph[3]  # Identification field
            return ipid

        return None

    def _connect_scan_fallback(self, target: str, ports: List[int]) -> List[ScanResult]:
        """Fallback to TCP connect scan when no admin privileges"""
        results = []

        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((target, port))
                sock.close()

                if result == 0:
                    state = PortState.OPEN
                    self.stats['ports_open'] += 1
                else:
                    state = PortState.CLOSED
                    self.stats['ports_closed'] += 1

                results.append(ScanResult(
                    target=target,
                    port=port,
                    state=state,
                    scan_type=ScanType.CONNECT,
                    reason="connect() scan (no admin)"
                ))
            except socket.timeout:
                results.append(ScanResult(
                    target=target,
                    port=port,
                    state=PortState.FILTERED,
                    scan_type=ScanType.CONNECT,
                    reason="timeout"
                ))
                self.stats['ports_filtered'] += 1
            except Exception as e:
                results.append(ScanResult(
                    target=target,
                    port=port,
                    state=PortState.FILTERED,
                    scan_type=ScanType.CONNECT,
                    reason=str(e)
                ))

        return results

    def fragment_scan(self, target: str, ports: List[int],
                      fragment_size: int = 8) -> List[ScanResult]:
        """
        Fragmented Packet Scan

        Splits TCP header across IP fragments to evade IDS/IPS
        Many systems don't reassemble before inspection
        """
        results = []

        for port in ports:
            config = PacketConfig(fragment=True, fragment_size=fragment_size)

            # Build full packet
            packet = self._build_packet(target, port, ScanType.SYN, config)

            # Fragment IP packet
            fragments = self._fragment_packet(packet, fragment_size)

            # Send fragments
            for frag in fragments:
                self._send_packet(frag, target)
                time.sleep(0.01)  # Small delay between fragments

            # Receive response
            response = self._receive_response(target, port)
            state, flags, ttl, window = self._analyze_response(
                response[0] if response else None, ScanType.SYN, port
            )

            results.append(ScanResult(
                target=target,
                port=port,
                state=state,
                scan_type=ScanType.SYN,
                response_flags=flags,
                reason=f"fragmented ({fragment_size} byte chunks)"
            ))

        return results

    def _fragment_packet(self, packet: bytes, frag_size: int) -> List[bytes]:
        """Fragment a packet into smaller pieces"""
        ip_header = packet[:20]
        payload = packet[20:]

        fragments = []
        offset = 0

        while offset < len(payload):
            chunk = payload[offset:offset + frag_size]
            is_last = (offset + frag_size >= len(payload))

            # Rebuild IP header with fragment info
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

            # Calculate flags and fragment offset
            flags_frag = (offset // 8) & 0x1FFF
            if not is_last:
                flags_frag |= 0x2000  # More Fragments flag

            new_ip_header = struct.pack(
                '!BBHHHBBH4s4s',
                iph[0],              # Version + IHL
                iph[1],              # TOS
                20 + len(chunk),     # Total length
                iph[3],              # Identification
                flags_frag,          # Flags + Fragment Offset
                iph[5],              # TTL
                iph[6],              # Protocol
                0,                   # Checksum (recalculate)
                iph[8],              # Source IP
                iph[9]               # Dest IP
            )

            # Recalculate checksum
            checksum = IPHeader.checksum(new_ip_header)
            new_ip_header = struct.pack(
                '!BBHHHBBH4s4s',
                iph[0], iph[1], 20 + len(chunk), iph[3],
                flags_frag, iph[5], iph[6], checksum,
                iph[8], iph[9]
            )

            fragments.append(new_ip_header + chunk)
            offset += frag_size

        return fragments

    def udp_scan(self, target: str, ports: List[int]) -> List[ScanResult]:
        """
        UDP Scan

        Sends empty UDP packets
        ICMP Port Unreachable = Closed
        No response = Open|Filtered
        UDP response = Open
        """
        results = []

        for port in ports:
            src_ip = self._get_local_ip()
            src_port = self._random_source_port()

            # Build UDP packet
            udp_header = UDPHeader.build(
                src_port=src_port,
                dst_port=port,
                src_ip=src_ip,
                dst_ip=target
            )

            ip_header = IPHeader.build(
                src_ip=src_ip,
                dst_ip=target,
                protocol=17,  # UDP
                payload_len=len(udp_header)
            )

            packet = ip_header + udp_header
            self._send_packet(packet, target)

            # Wait for ICMP response or timeout
            # Note: Would need ICMP socket to receive port unreachable
            time.sleep(0.5)

            # For now, assume open|filtered if no crash
            results.append(ScanResult(
                target=target,
                port=port,
                state=PortState.OPEN_FILTERED,
                scan_type=ScanType.UDP,
                reason="udp probe"
            ))

        return results

    def os_fingerprint_probe(self, target: str) -> Dict[str, Any]:
        """
        Send OS fingerprinting probes

        Returns raw data for OS classification
        """
        probes = {}

        if not self.admin_mode:
            return {'error': 'Requires admin privileges'}

        # Probe 1: SYN to open port
        syn_result = self.syn_scan(target, [80, 443, 22])
        open_port = next((r.port for r in syn_result if r.state == PortState.OPEN), None)

        if open_port:
            probes['open_port'] = open_port
            probes['syn_response'] = {
                'ttl': syn_result[0].ttl_received,
                'window': syn_result[0].window_size,
                'flags': syn_result[0].response_flags
            }

        # Probe 2: ICMP Echo
        icmp_result = self._send_icmp_echo(target)
        if icmp_result:
            probes['icmp_echo'] = icmp_result

        # Probe 3: ICMP Timestamp
        ts_result = self._send_icmp_timestamp(target)
        if ts_result:
            probes['icmp_timestamp'] = ts_result

        # Probe 4: TCP options response
        if open_port:
            options_result = self._probe_tcp_options(target, open_port)
            if options_result:
                probes['tcp_options'] = options_result

        return probes

    def _send_icmp_echo(self, target: str) -> Optional[Dict]:
        """Send ICMP echo and analyze response"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(self.timeout)

            icmp_packet = ICMPHeader.build_echo(payload=b'PURPLESUITE')
            sock.sendto(icmp_packet, (target, 0))

            data, addr = sock.recvfrom(1024)
            sock.close()

            # Parse response
            ip_header = data[:20]
            iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

            return {
                'ttl': iph[5],
                'df_bit': bool(iph[4] & 0x4000),
                'id': iph[3]
            }
        except:
            return None

    def _send_icmp_timestamp(self, target: str) -> Optional[Dict]:
        """Send ICMP timestamp request"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(self.timeout)

            icmp_packet = ICMPHeader.build_timestamp()
            sock.sendto(icmp_packet, (target, 0))

            data, addr = sock.recvfrom(1024)
            sock.close()

            # Parse timestamp response
            icmp_data = data[20:]  # Skip IP header
            if len(icmp_data) >= 20:
                ts = struct.unpack('!BBHHIII', icmp_data[:20])
                return {
                    'originate': ts[4],
                    'receive': ts[5],
                    'transmit': ts[6],
                    'supported': True
                }
            return {'supported': False}
        except:
            return None

    def _probe_tcp_options(self, target: str, port: int) -> Optional[Dict]:
        """Probe TCP options handling"""
        # Build SYN with specific options
        options = b''
        options += struct.pack('!BBH', 2, 4, 1460)  # MSS
        options += struct.pack('!B', 1)  # NOP
        options += struct.pack('!BBB', 3, 3, 7)  # Window Scale
        options += struct.pack('!B', 1)  # NOP
        options += struct.pack('!B', 1)  # NOP
        options += struct.pack('!BB', 4, 2)  # SACK Permitted

        # Pad to 4-byte boundary
        while len(options) % 4:
            options += b'\x00'

        config = PacketConfig(options=options)
        results = self.syn_scan(target, [port], config)

        if results and results[0].state == PortState.OPEN:
            return {
                'window': results[0].window_size,
                'ttl': results[0].ttl_received
            }
        return None

    def close(self):
        """Clean up sockets"""
        if self._sock:
            try:
                self._sock.close()
            except:
                pass
        if self._recv_sock:
            try:
                self._recv_sock.close()
            except:
                pass

    def get_stats(self) -> Dict[str, int]:
        """Get scan statistics"""
        return self.stats.copy()

    def reset_stats(self):
        """Reset statistics"""
        self.stats = {
            'packets_sent': 0,
            'packets_received': 0,
            'ports_open': 0,
            'ports_closed': 0,
            'ports_filtered': 0
        }


# Convenience functions
def syn_scan(target: str, ports: List[int], **kwargs) -> List[ScanResult]:
    """Quick SYN scan"""
    engine = RawPacketEngine()
    results = engine.syn_scan(target, ports)
    engine.close()
    return results


def stealth_scan(target: str, ports: List[int],
                 scan_type: str = 'syn', **kwargs) -> List[ScanResult]:
    """
    Stealth scan with type selection

    Types: syn, fin, null, xmas, ack, window, maimon
    """
    engine = RawPacketEngine()

    scan_map = {
        'syn': engine.syn_scan,
        'fin': engine.fin_scan,
        'null': engine.null_scan,
        'xmas': engine.xmas_scan,
        'ack': engine.ack_scan,
        'window': engine.window_scan,
        'maimon': engine.maimon_scan
    }

    scan_func = scan_map.get(scan_type.lower(), engine.syn_scan)
    results = scan_func(target, ports)
    engine.close()
    return results


if __name__ == "__main__":
    import sys

    print("=" * 60)
    print("Raw Packet Engine - Elite Scanning")
    print("=" * 60)

    if not is_admin():
        print("[!] Warning: Not running as admin - limited to connect scans")
    else:
        print("[+] Running with admin privileges - full raw packet access")

    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    ports = [22, 80, 443, 8080]

    engine = RawPacketEngine()

    print(f"\n[*] Target: {target}")
    print(f"[*] Ports: {ports}")

    # SYN Scan
    print("\n[+] Running SYN scan...")
    results = engine.syn_scan(target, ports)
    for r in results:
        print(f"    Port {r.port}: {r.state.value} ({r.response_flags})")

    print(f"\n[*] Stats: {engine.get_stats()}")
    engine.close()
