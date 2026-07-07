import asyncio
import logging
import os
import time
import re
from google import genai
from google.genai.errors import ClientError
from .models import Finding

logger = logging.getLogger(__name__)

# ── Gemini client — key from environment only ─────────────────────────────
_GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "")
if not _GEMINI_KEY:
    logger.warning(
        "GEMINI_API_KEY not set — narrative generation will return fallback text. "
        "Set it in your .env file."
    )
client = genai.Client(api_key=_GEMINI_KEY) if _GEMINI_KEY else None


# Model fallback chain — tries each model in order if quota is exhausted
MODEL_FALLBACK_CHAIN = [
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
]

RPM_LIMIT = 15
MIN_INTERVAL_SECONDS = 60.0 / RPM_LIMIT  # 4.0s
MAX_RETRIES = 3

_queue: asyncio.Queue = None
_worker_started: bool = False
_last_call_time: float = 0.0


def _get_queue() -> asyncio.Queue:
    global _queue
    if _queue is None:
        _queue = asyncio.Queue()
    return _queue


def _build_prompt(finding: Finding) -> str:
    alert_summary = "\n".join([
        f"- [{a.timestamp.strftime('%H:%M:%S')}] Rule {a.rule_id}: {a.rule_description} (src: {a.src_ip})"
        for a in finding.matched_alerts
    ])
    return (
        "You are a senior SOC analyst writing a concise incident brief.\n\n"
        "The following security events were detected:\n\n"
        f"{alert_summary}\n\n"
        f"MITRE Tactic: {finding.mitre_tactic}\n"
        f"MITRE Technique: {finding.mitre_technique}\n"
        f"Severity: {finding.severity}\n\n"
        "Write a 3-sentence plain-English narrative explaining what the attacker did, "
        "how far they got, and what threat this represents. No bullet points, just a paragraph."
    )


def _parse_retry_delay(error: Exception) -> float:
    text = str(error)
    match = re.search(r'retryDelay.*?(\d+(?:\.\d+)?)', text)
    if match:
        return float(match.group(1)) + 2.0
    match = re.search(r'retry in (\d+(?:\.\d+)?)s', text)
    if match:
        return float(match.group(1)) + 2.0
    return 62.0


def _call_gemini(finding: Finding) -> str:
    """Synchronous Gemini call with model fallback + retry. Runs in thread executor."""
    if not client:
        return (
            f"Narrative unavailable — GEMINI_API_KEY not configured. "
            f"Finding: {finding.summary}. "
            f"Tactic: {finding.mitre_tactic} | Technique: {finding.mitre_technique}."
        )

    prompt = _build_prompt(finding)

    for model in MODEL_FALLBACK_CHAIN:
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                response = client.models.generate_content(
                    model=model,
                    contents=prompt
                )
                return response.text

            except ClientError as e:
                if e.code == 429:
                    retry_delay = _parse_retry_delay(e)
                    if attempt < MAX_RETRIES:
                        logger.warning(
                            "429 on model=%s attempt=%d — waiting %.1fs",
                            model, attempt, retry_delay
                        )
                        time.sleep(retry_delay)
                    else:
                        logger.warning(
                            "429 on model=%s — exhausted retries, trying next model",
                            model
                        )
                        break
                else:
                    logger.error("Gemini ClientError on model=%s: %s", model, e)
                    break

            except Exception as e:
                logger.error("Unexpected error on model=%s: %s", model, e)
                break

    logger.error("All Gemini models exhausted for: %s", finding.rule_name)
    return (
        f"Automated narrative unavailable (API quota exhausted). "
        f"Finding: {finding.summary}. "
        f"Tactic: {finding.mitre_tactic} | Technique: {finding.mitre_technique}."
    )


async def _narrative_worker():
    global _last_call_time
    queue = _get_queue()
    logger.info("Narrative worker started (%ds gap, %d RPM cap)",
                int(MIN_INTERVAL_SECONDS), RPM_LIMIT)

    while True:
        finding, future = await queue.get()

        elapsed = time.monotonic() - _last_call_time
        wait_for = MIN_INTERVAL_SECONDS - elapsed
        if wait_for > 0:
            await asyncio.sleep(wait_for)

        loop = asyncio.get_event_loop()
        try:
            narrative = await loop.run_in_executor(None, _call_gemini, finding)
        except Exception as e:
            logger.error("Gemini call failed for '%s': %s", finding.rule_name, e)
            narrative = f"Narrative generation failed. Finding: {finding.summary}"

        _last_call_time = time.monotonic()
        future.set_result(narrative)
        queue.task_done()


async def generate_narrative(finding: Finding) -> str:
    global _worker_started
    queue = _get_queue()

    if not _worker_started:
        _worker_started = True
        asyncio.create_task(_narrative_worker())
        logger.info("Narrative worker task created")

    loop = asyncio.get_event_loop()
    future = loop.create_future()
    await queue.put((finding, future))

    queue_pos = queue.qsize()
    if queue_pos > 1:
        logger.info("Finding '%s' queued at position %d (~%.0fs wait)",
                    finding.rule_name, queue_pos, queue_pos * MIN_INTERVAL_SECONDS)

    return await future