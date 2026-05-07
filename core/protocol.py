#!/usr/bin/env python3
"""
protocol.py - Unified C2 Protocol
=================================
Shared wire protocol, message schemas, and encryption for agent<->C2 communication.
Both c2_agent_framework and c2_manager should use this module.
"""

import os
import json
import base64
import struct
import hashlib
import secrets
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple, Union
from dataclasses import dataclass, asdict
from enum import Enum

from .types import (
    Task, TaskResult, TaskType, TaskStatus,
    AgentInfo, Agent, AgentStatus, CommProtocol
)


###############################################################################
# PROTOCOL VERSION & CONSTANTS
###############################################################################

PROTOCOL_VERSION = "1.0"
MAGIC_BYTES = b'\xDE\xAD\xBE\xEF'
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32


###############################################################################
# MESSAGE TYPES
###############################################################################

class MessageType(Enum):
    """C2 message types"""
    BEACON = "beacon"
    TASK = "task"
    TASK_RESULT = "result"
    REGISTER = "register"
    HEARTBEAT = "heartbeat"
    EXIT = "exit"
    ERROR = "error"
    ACK = "ack"


###############################################################################
# MESSAGE STRUCTURES
###############################################################################

@dataclass
class C2Message:
    """
    Canonical C2 message format.
    All agent<->C2 communication uses this structure.
    """
    version: str = PROTOCOL_VERSION
    message_type: MessageType = MessageType.BEACON
    agent_id: str = ""
    timestamp: str = ""
    payload: Dict = None

    def __post_init__(self):
        if self.timestamp == "":
            self.timestamp = datetime.now().isoformat()
        if self.payload is None:
            self.payload = {}

    def to_dict(self) -> Dict:
        return {
            "version": self.version,
            "type": self.message_type.value,
            "agent_id": self.agent_id,
            "timestamp": self.timestamp,
            "payload": self.payload
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    def to_bytes(self) -> bytes:
        return self.to_json().encode('utf-8')

    @classmethod
    def from_dict(cls, data: Dict) -> 'C2Message':
        return cls(
            version=data.get('version', PROTOCOL_VERSION),
            message_type=MessageType(data.get('type', 'beacon')),
            agent_id=data.get('agent_id', ''),
            timestamp=data.get('timestamp', ''),
            payload=data.get('payload', {})
        )

    @classmethod
    def from_json(cls, json_str: str) -> 'C2Message':
        return cls.from_dict(json.loads(json_str))

    @classmethod
    def from_bytes(cls, data: bytes) -> 'C2Message':
        return cls.from_json(data.decode('utf-8'))


###############################################################################
# BEACON MESSAGE
###############################################################################

def create_beacon_message(agent_info: AgentInfo) -> C2Message:
    """Create a beacon message from agent to C2"""
    return C2Message(
        message_type=MessageType.BEACON,
        agent_id=agent_info.agent_id,
        payload={
            "agent": agent_info.to_dict() if hasattr(agent_info, 'to_dict') else asdict(agent_info)
        }
    )


def parse_beacon_message(msg: C2Message) -> Optional[AgentInfo]:
    """Parse beacon message and extract agent info"""
    if msg.message_type != MessageType.BEACON:
        return None
    agent_data = msg.payload.get('agent', {})
    return AgentInfo.from_dict(agent_data)


###############################################################################
# TASK MESSAGES
###############################################################################

def create_task_message(agent_id: str, tasks: List[Task]) -> C2Message:
    """Create task assignment message from C2 to agent"""
    return C2Message(
        message_type=MessageType.TASK,
        agent_id=agent_id,
        payload={
            "tasks": [t.to_dict() if hasattr(t, 'to_dict') else asdict(t) for t in tasks]
        }
    )


def parse_task_message(msg: C2Message) -> List[Task]:
    """Parse task message and extract tasks"""
    if msg.message_type != MessageType.TASK:
        return []
    tasks_data = msg.payload.get('tasks', [])
    return [Task.from_dict(t) for t in tasks_data]


def create_result_message(result: TaskResult) -> C2Message:
    """Create task result message from agent to C2"""
    return C2Message(
        message_type=MessageType.TASK_RESULT,
        agent_id=result.agent_id,
        payload={
            "result": result.to_dict() if hasattr(result, 'to_dict') else asdict(result)
        }
    )


def parse_result_message(msg: C2Message) -> Optional[TaskResult]:
    """Parse result message"""
    if msg.message_type != MessageType.TASK_RESULT:
        return None
    result_data = msg.payload.get('result', {})
    return TaskResult.from_dict(result_data)


###############################################################################
# ENCRYPTION ENGINE - Shared between agent and C2
###############################################################################

class EncryptionEngine:
    """
    Unified encryption engine for C2 communications.
    Uses AES-256-GCM with 12-byte nonce.

    Wire format:
    [4-byte magic][12-byte nonce][ciphertext][16-byte tag]
    """

    def __init__(self, key: bytes = None):
        self.key = key or os.urandom(KEY_SIZE)
        self._nonce_counter = 0

    def _generate_nonce(self) -> bytes:
        """Generate unique nonce using counter + random"""
        counter_bytes = struct.pack('>Q', self._nonce_counter)
        random_bytes = os.urandom(4)
        self._nonce_counter += 1
        return counter_bytes + random_bytes

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt data with AES-256-GCM.
        Returns: magic + nonce + ciphertext + tag
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            nonce = self._generate_nonce()
            aesgcm = AESGCM(self.key)
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)

            return MAGIC_BYTES + nonce + ciphertext

        except ImportError:
            # Fallback to XOR (NOT SECURE - development only)
            return MAGIC_BYTES + self._xor_cipher(plaintext)

    def decrypt(self, data: bytes) -> bytes:
        """
        Decrypt data.
        Expects: magic + nonce + ciphertext + tag
        """
        # Verify magic bytes
        if not data.startswith(MAGIC_BYTES):
            raise ValueError("Invalid message format - magic bytes mismatch")

        data = data[len(MAGIC_BYTES):]

        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            nonce = data[:NONCE_SIZE]
            ciphertext = data[NONCE_SIZE:]

            aesgcm = AESGCM(self.key)
            return aesgcm.decrypt(nonce, ciphertext, None)

        except ImportError:
            return self._xor_cipher(data)

    def _xor_cipher(self, data: bytes) -> bytes:
        """XOR fallback - NOT SECURE"""
        key_len = len(self.key)
        return bytes([data[i] ^ self.key[i % key_len] for i in range(len(data))])

    @staticmethod
    def derive_key(password: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """Derive key from password using PBKDF2"""
        salt = salt or os.urandom(16)
        key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, dklen=KEY_SIZE)
        return key, salt

    @staticmethod
    def generate_key() -> bytes:
        """Generate a new random key"""
        return os.urandom(KEY_SIZE)

    def get_key_b64(self) -> str:
        """Get key as base64 string"""
        return base64.b64encode(self.key).decode('ascii')

    @classmethod
    def from_key_b64(cls, key_b64: str) -> 'EncryptionEngine':
        """Create engine from base64 key"""
        key = base64.b64decode(key_b64)
        return cls(key)


###############################################################################
# MESSAGE ENCODER/DECODER - Complete wire protocol
###############################################################################

class MessageCodec:
    """
    Complete message codec for C2 protocol.
    Handles: serialization -> encryption -> base64 encoding (and reverse)
    """

    def __init__(self, encryption_key: bytes = None):
        self.encryption = EncryptionEngine(encryption_key)

    def encode(self, message: C2Message) -> str:
        """
        Encode message for transmission.
        Returns base64 string suitable for HTTP transport.
        """
        # Serialize to JSON bytes
        json_bytes = message.to_bytes()

        # Encrypt
        encrypted = self.encryption.encrypt(json_bytes)

        # Base64 encode for transport
        return base64.b64encode(encrypted).decode('ascii')

    def decode(self, encoded: str) -> C2Message:
        """
        Decode received message.
        Expects base64 string.
        """
        # Base64 decode
        encrypted = base64.b64decode(encoded)

        # Decrypt
        json_bytes = self.encryption.decrypt(encrypted)

        # Deserialize
        return C2Message.from_bytes(json_bytes)

    def encode_bytes(self, message: C2Message) -> bytes:
        """Encode message to encrypted bytes (for non-HTTP transports)"""
        json_bytes = message.to_bytes()
        return self.encryption.encrypt(json_bytes)

    def decode_bytes(self, data: bytes) -> C2Message:
        """Decode encrypted bytes to message"""
        json_bytes = self.encryption.decrypt(data)
        return C2Message.from_bytes(json_bytes)


###############################################################################
# HTTP PROFILE - Defines HTTP request/response format
###############################################################################

@dataclass
class HTTPProfile:
    """HTTP C2 profile configuration"""
    name: str = "default"
    description: str = "Standard HTTP/S profile"

    # Request configuration
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    beacon_uri: str = "/api/news"
    task_uri: str = "/api/update"
    result_uri: str = "/api/submit"

    # Headers
    headers: Dict[str, str] = None

    # Timing
    jitter: float = 0.2
    sleep_interval: int = 60

    def __post_init__(self):
        if self.headers is None:
            self.headers = {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive"
            }

    def get_beacon_headers(self, host: str) -> Dict[str, str]:
        """Get headers for beacon request"""
        headers = dict(self.headers)
        headers['Host'] = host
        headers['User-Agent'] = self.user_agent
        return headers


# Predefined profiles
HTTP_PROFILES = {
    "default": HTTPProfile(),
    "amazon": HTTPProfile(
        name="amazon",
        description="Mimics Amazon traffic",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
        beacon_uri="/s/ref=nb_sb_noss",
        task_uri="/gp/cart/view.html",
        result_uri="/ap/signin"
    ),
    "google": HTTPProfile(
        name="google",
        description="Mimics Google traffic",
        beacon_uri="/search",
        task_uri="/gen_204",
        result_uri="/complete/search"
    ),
    "slack": HTTPProfile(
        name="slack",
        description="Mimics Slack API traffic",
        user_agent="Slackbot 1.0",
        beacon_uri="/api/rtm.connect",
        task_uri="/api/conversations.list",
        result_uri="/api/chat.postMessage",
        headers={"Content-Type": "application/json"}
    )
}


###############################################################################
# KEY EXCHANGE (Simplified)
###############################################################################

class KeyExchange:
    """
    Simple key exchange mechanism.
    In production, use proper DH/ECDH.
    """

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        """Generate a simple keypair (public, private)"""
        private = os.urandom(32)
        public = hashlib.sha256(private).digest()
        return public, private

    @staticmethod
    def derive_shared_secret(my_private: bytes, their_public: bytes) -> bytes:
        """Derive shared secret from keypair"""
        return hashlib.sha256(my_private + their_public).digest()

    @staticmethod
    def create_session_key(shared_secret: bytes, context: bytes = b'') -> bytes:
        """Derive session key from shared secret"""
        return hashlib.sha256(shared_secret + context + b'session_key').digest()


###############################################################################
# CONVENIENCE FUNCTIONS
###############################################################################

def create_encrypted_beacon(agent_info: AgentInfo, codec: MessageCodec) -> str:
    """Create encrypted beacon message ready for transmission"""
    msg = create_beacon_message(agent_info)
    return codec.encode(msg)


def process_encrypted_beacon(encoded: str, codec: MessageCodec) -> Optional[AgentInfo]:
    """Process received encrypted beacon"""
    try:
        msg = codec.decode(encoded)
        return parse_beacon_message(msg)
    except Exception:
        return None


def create_encrypted_tasks(agent_id: str, tasks: List[Task], codec: MessageCodec) -> str:
    """Create encrypted task message"""
    msg = create_task_message(agent_id, tasks)
    return codec.encode(msg)


def process_encrypted_tasks(encoded: str, codec: MessageCodec) -> List[Task]:
    """Process received encrypted tasks"""
    try:
        msg = codec.decode(encoded)
        return parse_task_message(msg)
    except Exception:
        return []


def create_encrypted_result(result: TaskResult, codec: MessageCodec) -> str:
    """Create encrypted result message"""
    msg = create_result_message(result)
    return codec.encode(msg)


def process_encrypted_result(encoded: str, codec: MessageCodec) -> Optional[TaskResult]:
    """Process received encrypted result"""
    try:
        msg = codec.decode(encoded)
        return parse_result_message(msg)
    except Exception:
        return None
