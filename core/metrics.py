import datetime
import logging
import threading
import time
from flask import current_app, g, has_app_context, request

logger = logging.getLogger(__name__)

TELEMETRY_DOC_ID = 'global_telemetry'
EXCLUDED_PREFIXES = ('/static/', '/flasgger_static/')
EXCLUDED_PATHS = {'/favicon.ico', '/metrics', '/api/v1/metrics/summary'}


class MetricsTracker:
    """
    Tracks real-time request telemetry (total requests, successes, failures,
    and high-precision response times) and persists aggregates in MongoDB so
    metrics survive server restarts and stay consistent across workers.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._mem_total_requests = 0
        self._mem_success_count = 0
        self._mem_failure_count = 0
        self._mem_total_response_time_ms = 0.0

    @staticmethod
    def should_track(path: str) -> bool:
        if not path:
            return False
        if path in EXCLUDED_PATHS:
            return False
        return not any(path.startswith(prefix) for prefix in EXCLUDED_PREFIXES)

    @staticmethod
    def get_active_security_layers() -> list[str]:
        layers = ['JWT', 'OTP', 'RBAC', 'AES-256-GCM', 'RSA-OAEP', 'RSA-PSS']
        if has_app_context() and current_app.config.get('RATELIMIT_ENABLED', True):
            layers.append('Rate-Limiter')
        return layers

    def start_request(self):
        if self.should_track(request.path):
            g._metrics_start_ts = time.perf_counter()

    def end_request(self, response):
        path = getattr(request, 'path', '')
        if not self.should_track(path):
            return

        if hasattr(g, '_metrics_start_ts'):
            duration_ms = max(0.0, (time.perf_counter() - g._metrics_start_ts) * 1000.0)
        else:
            duration_ms = 0.0

        status_code = response.status_code
        is_success = 200 <= status_code < 400
        status_label = 'SUCCESS' if is_success else 'FAILURE'
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # Persist atomically in MongoDB
        persisted = False
        try:
            from core.db import system_metrics
            system_metrics().update_one(
                {'_id': TELEMETRY_DOC_ID},
                {
                    '$inc': {
                        'total_requests': 1,
                        'success_count': 1 if is_success else 0,
                        'failure_count': 0 if is_success else 1,
                        'total_response_time_ms': duration_ms,
                    },
                    '$set': {
                        'last_updated': now_iso,
                        'last_request': {
                            'method': request.method,
                            'path': path,
                            'status_code': status_code,
                            'duration_ms': round(duration_ms, 2),
                        },
                    },
                },
                upsert=True,
            )
            persisted = True
        except Exception as exc:
            logger.debug(f"MongoDB telemetry persistence fallback to memory: {exc}")

        if not persisted:
            with self._lock:
                self._mem_total_requests += 1
                if is_success:
                    self._mem_success_count += 1
                else:
                    self._mem_failure_count += 1
                self._mem_total_response_time_ms += duration_ms

        layers = self.get_active_security_layers()
        logger.info(
            f"Request: {request.method} {path} | "
            f"Status: {status_label} ({status_code}) | "
            f"Duration: {duration_ms:.2f}ms | "
            f"Security Layers: {', '.join(layers)}"
        )

    def _read_totals(self) -> dict:
        try:
            from core.db import system_metrics
            doc = system_metrics().find_one({'_id': TELEMETRY_DOC_ID})
            if doc:
                return {
                    'total_requests': int(doc.get('total_requests', 0)),
                    'success_count': int(doc.get('success_count', 0)),
                    'failure_count': int(doc.get('failure_count', 0)),
                    'total_response_time_ms': float(doc.get('total_response_time_ms', 0.0)),
                    'last_updated': doc.get('last_updated'),
                    'last_request': doc.get('last_request'),
                    'persisted': True,
                }
            return {
                'total_requests': 0,
                'success_count': 0,
                'failure_count': 0,
                'total_response_time_ms': 0.0,
                'last_updated': None,
                'last_request': None,
                'persisted': True,
            }
        except Exception:
            with self._lock:
                return {
                    'total_requests': self._mem_total_requests,
                    'success_count': self._mem_success_count,
                    'failure_count': self._mem_failure_count,
                    'total_response_time_ms': self._mem_total_response_time_ms,
                    'last_updated': None,
                    'last_request': None,
                    'persisted': False,
                }

    def get_summary(self) -> dict:
        totals = self._read_totals()
        total = totals['total_requests']
        success = totals['success_count']
        failure = totals['failure_count']
        total_rt = totals['total_response_time_ms']

        avg_rt = (total_rt / total) if total > 0 else 0.0
        success_rate = ((success / total) * 100.0) if total > 0 else 0.0

        return {
            'total_requests': total,
            'success_count': success,
            'failure_count': failure,
            'success_rate': f"{success_rate:.2f}%",
            'success_rate_num': round(success_rate, 2),
            'avg_response_time_ms': f"{avg_rt:.2f}ms",
            'avg_response_time_num': round(avg_rt, 2),
            'security_layers': self.get_active_security_layers(),
            'last_updated': totals['last_updated'],
            'last_request': totals['last_request'],
            'persisted': totals['persisted'],
        }


metrics_tracker = MetricsTracker()
