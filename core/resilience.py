#!/usr/bin/env python3
"""
resilience.py - Error Handling, Retry Logic, and Fault Tolerance
=================================================================
Enterprise-grade error handling for Purple Suite.

Provides:
- Exponential backoff retry logic
- Circuit breaker pattern
- Timeout management
- Error categorization (transient vs permanent)
- Dead letter queues for failed tasks
- Health checks and recovery
"""

import logging
import time
import threading
from typing import Callable, Any, Optional, List, Tuple, Type
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from functools import wraps
import traceback

logger = logging.getLogger(__name__)


###############################################################################
# ERROR CATEGORIZATION
###############################################################################

class ErrorCategory(Enum):
    """Error severity and recoverability"""
    TRANSIENT = "transient"
    PERMANENT = "permanent"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    AUTHENTICATION = "auth"
    NETWORK = "network"
    UNKNOWN = "unknown"


@dataclass
class ErrorContext:
    """Context information about an error"""
    error: Exception
    category: ErrorCategory
    attempt: int
    total_attempts: int
    last_error: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    traceback: str = ""

    def to_dict(self):
        return {
            "error": str(self.error),
            "category": self.category.value,
            "attempt": self.attempt,
            "total_attempts": self.total_attempts,
            "timestamp": self.timestamp.isoformat(),
        }


###############################################################################
# RETRY DECORATOR WITH EXPONENTIAL BACKOFF
###############################################################################

class RetryConfig:
    """Configuration for retry behavior"""
    def __init__(
        self,
        max_attempts: int = 3,
        initial_delay: float = 1.0,
        max_delay: float = 60.0,
        exponential_base: float = 2.0,
        jitter: bool = True,
        transient_errors: Tuple[Type[Exception], ...] = (
            TimeoutError,
            ConnectionError,
            OSError,
        )
    ):
        self.max_attempts = max_attempts
        self.initial_delay = initial_delay
        self.max_delay = max_delay
        self.exponential_base = exponential_base
        self.jitter = jitter
        self.transient_errors = transient_errors


def retry_with_backoff(config: RetryConfig):
    """
    Decorator for automatic retry with exponential backoff.
    
    Usage:
        @retry_with_backoff(RetryConfig(max_attempts=5))
        def risky_operation():
            return do_something()
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            attempt = 0
            last_error = None
            
            while attempt < config.max_attempts:
                attempt += 1
                try:
                    logger.debug(f"Attempt {attempt}/{config.max_attempts}: {func.__name__}")
                    return func(*args, **kwargs)
                    
                except config.transient_errors as e:
                    last_error = e
                    if attempt < config.max_attempts:
                        delay = calculate_backoff(
                            attempt,
                            config.initial_delay,
                            config.max_delay,
                            config.exponential_base,
                            config.jitter
                        )
                        logger.warning(
                            f"Transient error in {func.__name__}: {str(e)}. "
                            f"Retrying in {delay:.1f}s (attempt {attempt}/{config.max_attempts})"
                        )
                        time.sleep(delay)
                    else:
                        logger.error(f"Failed after {attempt} attempts: {func.__name__}")
                        
                except Exception as e:
                    logger.error(f"Permanent error in {func.__name__}: {str(e)}")
                    raise
            
            raise last_error or RuntimeError(f"Operation failed after {config.max_attempts} attempts")
        
        return wrapper
    return decorator


def calculate_backoff(
    attempt: int,
    initial_delay: float,
    max_delay: float,
    exponential_base: float = 2.0,
    jitter: bool = True
) -> float:
    """
    Calculate backoff delay using exponential backoff with optional jitter.
    Formula: min(initial_delay * (base ^ (attempt - 1)), max_delay)
    """
    import random
    
    delay = min(initial_delay * (exponential_base ** (attempt - 1)), max_delay)
    
    if jitter:
        delay *= (0.5 + random.random())
    
    return delay


###############################################################################
# CIRCUIT BREAKER PATTERN
###############################################################################

class CircuitBreakerState(Enum):
    """Circuit breaker states"""
    CLOSED = "closed"      # Normal operation
    OPEN = "open"          # Too many failures, reject requests
    HALF_OPEN = "half_open"  # Testing if service recovered


class CircuitBreaker:
    """
    Implement circuit breaker pattern to prevent cascading failures.
    
    State transitions:
    CLOSED (normal) -> OPEN (failures exceed threshold)
    OPEN -> HALF_OPEN (after cooldown)
    HALF_OPEN -> CLOSED (test succeeds) or OPEN (test fails)
    """
    
    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        success_threshold: int = 2,
        cooldown_seconds: int = 60
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.success_threshold = success_threshold
        self.cooldown_seconds = cooldown_seconds
        
        self.state = CircuitBreakerState.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = None
        self.lock = threading.Lock()
        
        logger.info(f"CircuitBreaker '{name}' initialized")

    def call(self, func: Callable, *args, **kwargs) -> Any:
        """Execute function with circuit breaker protection"""
        with self.lock:
            if self.state == CircuitBreakerState.OPEN:
                if self._is_cooldown_expired():
                    logger.info(f"[{self.name}] Cooldown expired, entering HALF_OPEN")
                    self.state = CircuitBreakerState.HALF_OPEN
                    self.success_count = 0
                else:
                    raise RuntimeError(f"Circuit breaker '{self.name}' is OPEN")
        
        try:
            result = func(*args, **kwargs)
            self._record_success()
            return result
            
        except Exception as e:
            self._record_failure()
            raise

    def _record_success(self):
        """Record successful call"""
        with self.lock:
            self.failure_count = 0
            
            if self.state == CircuitBreakerState.HALF_OPEN:
                self.success_count += 1
                if self.success_count >= self.success_threshold:
                    logger.info(f"[{self.name}] Tests passed, returning to CLOSED")
                    self.state = CircuitBreakerState.CLOSED
                    self.success_count = 0

    def _record_failure(self):
        """Record failed call"""
        with self.lock:
            self.failure_count += 1
            self.last_failure_time = datetime.now()
            
            if self.state == CircuitBreakerState.HALF_OPEN:
                logger.warning(f"[{self.name}] Test failed, returning to OPEN")
                self.state = CircuitBreakerState.OPEN
                
            elif self.failure_count >= self.failure_threshold:
                logger.error(f"[{self.name}] Failure threshold reached, opening circuit")
                self.state = CircuitBreakerState.OPEN

    def _is_cooldown_expired(self) -> bool:
        """Check if cooldown period has expired"""
        if self.last_failure_time is None:
            return True
        
        elapsed = (datetime.now() - self.last_failure_time).total_seconds()
        return elapsed >= self.cooldown_seconds

    def get_state(self) -> dict:
        """Get circuit breaker status"""
        with self.lock:
            return {
                "name": self.name,
                "state": self.state.value,
                "failures": self.failure_count,
                "successes": self.success_count,
                "last_failure": self.last_failure_time.isoformat() if self.last_failure_time else None
            }


###############################################################################
# DEAD LETTER QUEUE FOR FAILED TASKS
###############################################################################

@dataclass
class FailedTask:
    """Record of a failed task for retry"""
    task_id: str
    task_data: dict
    error: str
    attempt_count: int
    first_failure: datetime = field(default_factory=datetime.now)
    last_failure: datetime = field(default_factory=datetime.now)
    next_retry: datetime = field(default_factory=datetime.now)


class DeadLetterQueue:
    """Queue for storing and tracking failed tasks"""
    
    def __init__(self, max_retries: int = 3):
        self.max_retries = max_retries
        self.failed_tasks: dict[str, FailedTask] = {}
        self.lock = threading.Lock()

    def add_failure(self, task_id: str, task_data: dict, error: str):
        """Record a task failure"""
        with self.lock:
            if task_id in self.failed_tasks:
                task = self.failed_tasks[task_id]
                task.attempt_count += 1
                task.last_failure = datetime.now()
                task.next_retry = datetime.now() + timedelta(seconds=2 ** task.attempt_count)
            else:
                task = FailedTask(
                    task_id=task_id,
                    task_data=task_data,
                    error=error,
                    attempt_count=1
                )
                self.failed_tasks[task_id] = task

            if task.attempt_count > self.max_retries:
                logger.error(f"Task {task_id} exceeded max retries, moving to dead letter")
                return False
            
            logger.warning(f"Task {task_id} queued for retry (attempt {task.attempt_count})")
            return True

    def get_ready_for_retry(self) -> List[FailedTask]:
        """Get tasks ready for retry"""
        with self.lock:
            ready = [
                task for task in self.failed_tasks.values()
                if task.next_retry <= datetime.now() and task.attempt_count <= self.max_retries
            ]
            return ready

    def mark_success(self, task_id: str):
        """Mark task as recovered"""
        with self.lock:
            if task_id in self.failed_tasks:
                del self.failed_tasks[task_id]
                logger.info(f"Task {task_id} recovered after failures")

    def list_dead_letters(self) -> List[dict]:
        """List tasks that exceeded retry limits"""
        with self.lock:
            return [
                {
                    "task_id": task.task_id,
                    "error": task.error,
                    "attempts": task.attempt_count,
                    "first_failure": task.first_failure.isoformat(),
                }
                for task in self.failed_tasks.values()
                if task.attempt_count > self.max_retries
            ]


###############################################################################
# HEALTH CHECK INFRASTRUCTURE
###############################################################################

class HealthCheck:
    """Health check for system components"""
    
    def __init__(self, name: str, check_func: Callable, interval_seconds: int = 30):
        self.name = name
        self.check_func = check_func
        self.interval_seconds = interval_seconds
        
        self.is_healthy = True
        self.last_check = None
        self.last_error = None
        self.failure_count = 0

    def run_check(self) -> bool:
        """Execute health check"""
        try:
            result = self.check_func()
            self.is_healthy = result
            self.last_check = datetime.now()
            self.failure_count = 0 if result else self.failure_count + 1
            
            if not result:
                logger.warning(f"Health check '{self.name}' failed")
            
            return result
            
        except Exception as e:
            self.is_healthy = False
            self.last_error = str(e)
            self.failure_count += 1
            logger.error(f"Health check '{self.name}' error: {str(e)}")
            return False

    def is_degraded(self) -> bool:
        """Check if component is in degraded state"""
        return self.failure_count >= 2


class HealthCheckMonitor:
    """Monitor multiple health checks"""
    
    def __init__(self):
        self.checks: dict[str, HealthCheck] = {}
        self.running = False

    def register(self, check: HealthCheck):
        """Register a health check"""
        self.checks[check.name] = check
        logger.info(f"Registered health check: {check.name}")

    def get_status(self) -> dict:
        """Get overall system health status"""
        statuses = {}
        degraded_count = 0
        
        for name, check in self.checks.items():
            status = {
                "healthy": check.is_healthy,
                "last_check": check.last_check.isoformat() if check.last_check else None,
                "failures": check.failure_count,
            }
            statuses[name] = status
            
            if check.is_degraded():
                degraded_count += 1
        
        overall_health = "healthy" if degraded_count == 0 else "degraded" if degraded_count < len(self.checks) else "unhealthy"
        
        return {
            "overall": overall_health,
            "components": statuses
        }


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    
    config = RetryConfig(max_attempts=3)
    
    @retry_with_backoff(config)
    def test_operation():
        import random
        if random.random() < 0.7:
            raise ConnectionError("Network error")
        return "Success!"
    
    try:
        result = test_operation()
        print(f"Result: {result}")
    except Exception as e:
        print(f"Failed: {e}")
    
    cb = CircuitBreaker("test_service", failure_threshold=3, cooldown_seconds=5)
    print(f"Circuit breaker status: {cb.get_state()}")
