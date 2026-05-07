#!/usr/bin/env python3
"""
Persistence Modules
===================
Methods for maintaining access to compromised hosts.

Available modules:
- persistence_registry: Windows registry-based persistence
- persistence_service: Windows service-based persistence
- persistence_schtask: Scheduled task persistence
- persistence_cron: Linux cron-based persistence
- persistence_ssh_key: SSH authorized_keys persistence
"""

from .persistence_registry import *
from .persistence_service import *
from .persistence_schtask import *
from .persistence_cron import *
from .persistence_ssh_key import *

__all__ = [
    'RegistryPersistence',
    'ServicePersistence',
    'ScheduledTaskPersistence',
    'CronPersistence',
    'SSHKeyPersistence',
]
