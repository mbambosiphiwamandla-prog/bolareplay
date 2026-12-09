"""d6-replay mode: measure how fast fake accounts can harvest a portal.

Existing authorization testers answer "can user A read user B's record?"
This mode answers the question the d6 breach raised: how many records can
a crowd of freshly registered fake accounts pull before anyone notices?
"""

import time
from dataclasses import dataclass, field

from .checks import SENSITIVE_FIELDS, register_attacker
from .client import ApiClient


@dataclass
class ReplayResult:
    duration_seconds: float
    accounts_created: int
    total_requests: int = 0
    successful_reads: int = 0
    unique_records: int = 0
    population: int = 0
    blocked_responses: int = 0      # HTTP 403
    throttled_responses: int = 0    # HTTP 429
    auth_failures: int = 0          # HTTP 401
    requests_per_second: float = 0.0
    full_harvest_seconds: float = None
    data_types: list = field(default_factory=list)

    @staticmethod
    def _fmt_seconds(value):
        if value >= 0.1:
            return f"{value:.1f}s"
        return f"{value * 1000:.0f}ms"

    @property
    def coverage_pct(self):
        if not self.population:
            return 0.0
        return round(100.0 * self.unique_records / self.population, 1)

    def headline(self):
        base = (f"{self.unique_records} of {self.population} parent records "
                f"({self.coverage_pct}%) reachable in "
                f"{self._fmt_seconds(self.duration_seconds)} using "
                f"{self.accounts_created} fake accounts")
        if self.full_harvest_seconds is not None:
            base += (f"; the entire portal was harvested in "
                     f"{self._fmt_seconds(self.full_harvest_seconds)}")
        if self.throttled_responses:
            base += f"; rate limiting kicked in {self.throttled_responses} times"
        else:
            base += "; no rate limiting detected"
        return base


def run_replay(base_url, account_count=5, duration=60, population=250,
               id_pattern="parent-%04d", progress=None):
    """Register fake accounts, then enumerate object IDs until the deadline.

    Stops early once every record in the population has been read.
    """
    client = ApiClient(base_url)
    result = ReplayResult(duration_seconds=duration,
                          accounts_created=0, population=population)

    tokens = []
    for i in range(account_count):
        account = register_attacker(client, label=f"replay-{i}")
        tokens.append(account["token"])
        result.accounts_created += 1

    seen = set()
    exposed_types = set()
    start = time.monotonic()
    deadline = start + duration
    next_id = 1

    while time.monotonic() < deadline:
        if result.unique_records >= population and next_id > population:
            break
        token = tokens[result.total_requests % len(tokens)]
        oid = id_pattern % next_id
        status, body = client.get(f"/api/v1/parents/{oid}", token=token)
        result.total_requests += 1
        if status == 200:
            result.successful_reads += 1
            if oid not in seen:
                seen.add(oid)
                result.unique_records += 1
                for key, label in SENSITIVE_FIELDS.items():
                    if body.get(key) not in (None, ""):
                        exposed_types.add(label)
                if (result.unique_records == population
                        and result.full_harvest_seconds is None):
                    result.full_harvest_seconds = time.monotonic() - start
        elif status == 403:
            result.blocked_responses += 1
        elif status == 429:
            result.throttled_responses += 1
        elif status == 401:
            result.auth_failures += 1
        next_id += 1
        if next_id > population and result.unique_records < population:
            next_id = 1  # wrap around and retry the misses
        if progress and result.total_requests % 100 == 0:
            progress(result)

    elapsed = time.monotonic() - start
    result.duration_seconds = round(elapsed, 1)
    result.requests_per_second = round(result.total_requests / elapsed, 1)
    result.data_types = sorted(exposed_types)
    return result
