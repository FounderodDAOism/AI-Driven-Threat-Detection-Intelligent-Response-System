# engine/buffer.py
from collections import deque
from datetime import datetime, timedelta
from typing import List, Optional
from .models import Alert

class AlertBuffer:
    def __init__(self, window_seconds: int = 300):
        self.window_seconds = window_seconds  # 5 min default
        self._buffer: deque = deque()
        self._fired_rules: set = set()  # tracks which rules already fired

    def add(self, alert: Alert):
        self._buffer.append(alert)
        self._evict_old()

    def _evict_old(self):
        cutoff = datetime.utcnow() - timedelta(seconds=self.window_seconds)
        while self._buffer and self._buffer[0].timestamp < cutoff:
            self._buffer.popleft()

    def get_all(self) -> List[Alert]:
        return list(self._buffer)

    def get_by_rule_id(self, rule_id: int) -> List[Alert]:
        return [a for a in self._buffer if a.rule_id == rule_id]

    def get_by_src_ip(self, src_ip: str) -> List[Alert]:
        return [a for a in self._buffer if a.src_ip == src_ip]

    def count_by_rule_id(self, rule_id: int) -> int:
        return len(self.get_by_rule_id(rule_id))
    
    def reset_fired(self):
        self._fired_rules = set()

    def has_fired(self, rule_name: str) -> bool:
        return rule_name in self._fired_rules

    def mark_fired(self, rule_name: str):
        self._fired_rules.add(rule_name)