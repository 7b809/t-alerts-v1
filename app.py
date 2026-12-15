from datetime import datetime
import html
import logging
import os
import re
from zoneinfo import ZoneInfo

from dotenv import load_dotenv
from flask import Flask, jsonify, request
import requests

load_dotenv()

IST = ZoneInfo("Asia/Kolkata")
LOG_LEVEL_NAME = os.getenv("LOG_LEVEL", "INFO").strip().upper()
LOG_LEVEL = getattr(logging, LOG_LEVEL_NAME, logging.INFO)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
DEFAULT_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
USE_WEBHOOK_SECRET = os.getenv("USE_WEBHOOK_SECRET", "false").strip().lower() == "true"
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()


class IstFormatter(logging.Formatter):
    """Formats log timestamps in Asia/Kolkata (IST)."""

    def formatTime(self, record, datefmt=None):
        dt = datetime.fromtimestamp(record.created, tz=IST)
        if datefmt:
            return dt.strftime(datefmt)
        return dt.strftime("%Y-%m-%d %H:%M:%S IST")


class SensitiveDataRedactor(logging.Filter):
    """Redacts bot tokens, chat IDs, and webhook secrets from log messages."""

    def __init__(self, secrets: list[str]):
        super().__init__()
        self._patterns: list[re.Pattern] = [
            re.compile(r"(bot)\d+:[A-Za-z0-9_-]{20,}", re.IGNORECASE),
            re.compile(r"([?&]secret=)[^&\s]+", re.IGNORECASE),
        ]
        for secret in secrets:
            if secret and len(secret) >= 3:
                self._patterns.append(re.compile(re.escape(secret)))

    def _redact(self, text: str) -> str:
        redacted = text
        for pattern in self._patterns:
            if pattern.groups == 2:
                redacted = pattern.sub(r"\1[REDACTED]", redacted)
            elif pattern.groups == 1:
                redacted = pattern.sub(r"\1[REDACTED]", redacted)
            else:
                redacted = pattern.sub("[REDACTED]", redacted)
        return redacted

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self._redact(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: self._redact(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    self._redact(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
        return True


def configure_logging() -> logging.Logger:
    logger = logging.getLogger("tradingview_telegram_webhook")
    logger.setLevel(LOG_LEVEL)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setLevel(LOG_LEVEL)
        handler.setFormatter(
            IstFormatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        handler.addFilter(
            SensitiveDataRedactor(
                [TELEGRAM_BOT_TOKEN, DEFAULT_CHAT_ID, WEBHOOK_SECRET]
            )
        )
        logger.addHandler(handler)

    return logger


logger = configure_logging()

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


def now_ist_str() -> str:
    return datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")


def mask_chat_id(chat_id: str) -> str:
    """Returns a non-sensitive display mask for logs only."""
    if not chat_id:
        return "unset"
    if len(chat_id) <= 4:
        return "***"
    return f"{chat_id[:3]}***{chat_id[-2:]}"


def telegram_api_url(method: str) -> str:
    if not TELEGRAM_BOT_TOKEN:
        raise ValueError("Telegram bot token is not configured.")
    return f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{method}"


def post_telegram(method: str, payload: dict, chat_id: str) -> dict:
    """Sends a request to Telegram Bot API without leaking secrets in logs or errors."""
    url = telegram_api_url(method)
    masked_chat = mask_chat_id(chat_id)

    try:
        resp = requests.post(url, json=payload, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except requests.Timeout as exc:
        logger.warning(
            "Telegram %s timed out for chat=%s", method, masked_chat
        )
        raise RuntimeError("Telegram API request timed out.") from exc
    except requests.ConnectionError as exc:
        logger.error(
            "Telegram %s connection failed for chat=%s", method, masked_chat
        )
        raise RuntimeError("Unable to reach Telegram API.") from exc
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        logger.error(
            "Telegram %s HTTP error status=%s for chat=%s",
            method,
            status_code,
            masked_chat,
        )
        raise RuntimeError(
            f"Telegram API rejected request (HTTP {status_code})."
        ) from exc
    except ValueError as exc:
        logger.error(
            "Telegram %s returned invalid JSON for chat=%s", method, masked_chat
        )
        raise RuntimeError("Invalid response from Telegram API.") from exc
    except requests.RequestException as exc:
        logger.error(
            "Telegram %s request failed for chat=%s", method, masked_chat
        )
        raise RuntimeError("Telegram API request failed.") from exc

    if not isinstance(data, dict) or not data.get("ok"):
        logger.warning(
            "Telegram %s returned ok=false for chat=%s", method, masked_chat
        )
        raise RuntimeError("Telegram API reported an unsuccessful response.")

    return data


def send_telegram_message(
    text: str, chat_id: str, parse_mode: str = "HTML"
) -> dict:
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": parse_mode,
        "disable_web_page_preview": False,
    }
    return post_telegram("sendMessage", payload, chat_id)


def send_telegram_photo(
    photo_url: str, caption: str, chat_id: str, parse_mode: str = "HTML"
) -> dict:
    payload = {
        "chat_id": chat_id,
        "photo": photo_url,
        "caption": caption[:1024],
        "parse_mode": parse_mode,
    }
    return post_telegram("sendPhoto", payload, chat_id)


def is_authorized(req) -> bool:
    if not USE_WEBHOOK_SECRET:
        return True
    if not WEBHOOK_SECRET:
        logger.warning("USE_WEBHOOK_SECRET is true but WEBHOOK_SECRET is empty")
        return False
    token = (
        req.headers.get("X-Webhook-Secret", "").strip()
        or req.args.get("secret", "").strip()
    )
    return token == WEBHOOK_SECRET


def safe_html(value: object) -> str:
    return html.escape(str(value), quote=True)


def extract_webhook_payload(req) -> tuple[dict | str, bool]:
    """
    Attempts to unpack request payload into a dict.
    Returns (payload, unpacked_as_dict). If unpacking fails or body is non-dict,
    falls back cleanly to raw text so it is sent as a plain text Telegram message.
    """
    raw_text = req.get_data(as_text=True) or ""

    if req.is_json:
        try:
            parsed = req.get_json(silent=False)
            if isinstance(parsed, dict):
                return parsed, True
            if isinstance(parsed, str):
                return parsed, False
            return raw_text, False
        except Exception:
            logger.warning(
                "Payload JSON unpacking failed; falling back to text-only message"
            )
            return raw_text, False

    stripped = raw_text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            import json

            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return parsed, True
        except Exception:
            logger.warning(
                "Raw JSON-like payload could not be unpacked; sending as text"
            )

    return raw_text, False


def format_tradingview_payload(
    data: dict | str, unpacked_as_dict: bool = True
) -> tuple[str, str | None]:
    ts = now_ist_str()

    if not unpacked_as_dict or not isinstance(data, dict):
        clean_msg = (str(data) if data is not None else "").strip()
        if not clean_msg:
            clean_msg = "Empty payload received (unable to unpack)."
        return (
            f"<b>TradingView Alert (Text)</b>\n<pre>{safe_html(clean_msg)}</pre>\n<i>{safe_html(ts)}</i>",
            None,
        )

    try:
        symbol = str(data.get("symbol") or data.get("ticker") or "N/A").strip()
        action = (
            str(data.get("action") or data.get("side") or data.get("signal") or "")
            .strip()
            .upper()
        )
        price = data.get("price") or data.get("close")
        timeframe = data.get("timeframe") or data.get("interval")
        message = data.get("message") or data.get("alert") or data.get("text")
        chart_url = str(data.get("chart_url") or data.get("link") or "").strip()
        image_url = str(data.get("image_url") or data.get("photo_url") or "").strip()

        lines = ["<b>TradingView Alert</b>"]
        if symbol != "N/A":
            lines.append(f"<b>Symbol:</b> <code>{safe_html(symbol)}</code>")
        if action:
            lines.append(f"<b>Action:</b> <b>{safe_html(action)}</b>")
        if price is not None:
            lines.append(f"<b>Price:</b> <code>{safe_html(price)}</code>")
        if timeframe:
            lines.append(f"<b>Timeframe:</b> <code>{safe_html(timeframe)}</code>")
        if message:
            lines.append(f"\n{safe_html(message)}")
        if chart_url.startswith(("https://", "http://")):
            lines.append(f'\n<a href="{safe_html(chart_url)}">Open Chart</a>')
        if len(lines) == 1:
            lines.append(f"<pre>{safe_html(str(data))}</pre>")

        lines.append(f"\n<i>{safe_html(ts)}</i>")
        valid_image = (
            image_url if image_url.startswith(("https://", "http://")) else None
        )
        return "\n".join(lines), valid_image
    except Exception:
        logger.warning(
            "Dict field formatting failed; falling back to text-only representation"
        )
        fallback_text = str(data).strip() or "Unpackable payload"
        return (
            f"<b>TradingView Alert (Text)</b>\n<pre>{safe_html(fallback_text)}</pre>\n<i>{safe_html(ts)}</i>",
            None,
        )


@app.errorhandler(Exception)
def handle_unhandled_exception(exc: Exception):
    logger.exception("Unhandled application error: %s", exc.__class__.__name__)
    return jsonify(
        {
            "ok": False,
            "error": "Internal server error",
            "timestamp_ist": now_ist_str(),
        }
    ), 500


@app.get("/")
@app.get("/health")
def health():
    logger.debug("Health check requested")
    return jsonify(
        {
            "status": "ok",
            "service": "tradingview-telegram-flask",
            "timestamp_ist": now_ist_str(),
            "telegram_configured": bool(TELEGRAM_BOT_TOKEN and DEFAULT_CHAT_ID),
            "webhook_secret_enabled": USE_WEBHOOK_SECRET and bool(WEBHOOK_SECRET),
        }
    )


@app.post("/api/webhook/tradingview")
def tradingview_webhook():
    if not is_authorized(request):
        logger.warning(
            "Unauthorized TradingView webhook attempt from path=%s", request.path
        )
        return jsonify({"ok": False, "error": "Unauthorized webhook secret"}), 401

    chat_id = (request.args.get("chat_id") or DEFAULT_CHAT_ID).strip()
    if not chat_id:
        logger.error("Webhook rejected: target chat ID is missing")
        return jsonify({"ok": False, "error": "Target chat ID is not configured"}), 400

    payload, unpacked_as_dict = extract_webhook_payload(request)

    try:
        formatted_text, image_url = format_tradingview_payload(
            payload, unpacked_as_dict=unpacked_as_dict
        )
        if image_url and unpacked_as_dict:
            tg_res = send_telegram_photo(image_url, formatted_text, chat_id)
        else:
            tg_res = send_telegram_message(formatted_text, chat_id)

        logger.info(
            "TradingView alert delivered to chat=%s mode=%s has_image=%s",
            mask_chat_id(chat_id),
            "structured" if unpacked_as_dict else "text_fallback",
            bool(image_url and unpacked_as_dict),
        )
        return jsonify(
            {
                "ok": True,
                "mode": "structured" if unpacked_as_dict else "text_fallback",
                "timestamp_ist": now_ist_str(),
                "telegram_message_id": tg_res.get("result", {}).get("message_id"),
            }
        )
    except ValueError as exc:
        logger.error("Configuration error during webhook processing: %s", exc)
        return jsonify({"ok": False, "error": "Service configuration error"}), 500
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 502


@app.post("/api/telegram/send")
def direct_telegram_send():
    if not is_authorized(request):
        logger.warning("Unauthorized direct Telegram send attempt")
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    raw_text = request.get_data(as_text=True) or ""
    unpacked_as_dict = False
    body: dict = {}

    try:
        parsed = request.get_json(silent=False)
        if isinstance(parsed, dict):
            body = parsed
            unpacked_as_dict = True
    except Exception:
        logger.warning(
            "Direct send JSON unpacking failed; sending raw payload as text"
        )
        unpacked_as_dict = False

    if not unpacked_as_dict:
        chat_id = (request.args.get("chat_id") or DEFAULT_CHAT_ID).strip()
        if not chat_id:
            logger.error("Direct send rejected: target chat ID is missing")
            return jsonify({"ok": False, "error": "Target chat ID is not configured"}), 400

        fallback_body = raw_text.strip() or "Empty payload received (unable to unpack)."
        formatted_fallback = (
            f"<b>Message (Text)</b>\n<pre>{safe_html(fallback_body)}</pre>\n<i>{safe_html(now_ist_str())}</i>"
        )
        try:
            tg_res = send_telegram_message(formatted_fallback, chat_id, parse_mode="HTML")
            logger.info(
                "Direct Telegram fallback text delivered to chat=%s",
                mask_chat_id(chat_id),
            )
            return jsonify(
                {
                    "ok": True,
                    "mode": "text_fallback",
                    "timestamp_ist": now_ist_str(),
                    "telegram_message_id": tg_res.get("result", {}).get("message_id"),
                }
            )
        except ValueError as exc:
            logger.error("Configuration error during direct fallback send: %s", exc)
            return jsonify({"ok": False, "error": "Service configuration error"}), 500
        except RuntimeError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 502

    text = str(body.get("text", "")).strip()
    chat_id = str(body.get("chat_id") or DEFAULT_CHAT_ID).strip()
    image_url = str(body.get("image_url") or "").strip() or None
    parse_mode = str(body.get("parse_mode") or "HTML").strip()

    if parse_mode not in {"HTML", "Markdown", "MarkdownV2"}:
        return jsonify({"ok": False, "error": "Unsupported parse_mode"}), 400
    if not text and not image_url:
        return jsonify({"ok": False, "error": "Provide 'text' or 'image_url'"}), 400
    if not chat_id:
        logger.error("Direct send rejected: target chat ID is missing")
        return jsonify({"ok": False, "error": "Target chat ID is not configured"}), 400

    try:
        if image_url:
            if not image_url.startswith(("https://", "http://")):
                return jsonify({"ok": False, "error": "image_url must use http or https"}), 400
            tg_res = send_telegram_photo(
                image_url, text or "Chart Alert", chat_id, parse_mode=parse_mode
            )
        else:
            tg_res = send_telegram_message(text, chat_id, parse_mode=parse_mode)

        logger.info(
            "Direct Telegram message delivered to chat=%s has_image=%s",
            mask_chat_id(chat_id),
            bool(image_url),
        )
        return jsonify(
            {
                "ok": True,
                "mode": "structured",
                "timestamp_ist": now_ist_str(),
                "telegram_message_id": tg_res.get("result", {}).get("message_id"),
            }
        )
    except ValueError as exc:
        logger.error("Configuration error during direct send: %s", exc)
        return jsonify({"ok": False, "error": "Service configuration error"}), 500
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 502


if __name__ == "__main__":
    debug_enabled = os.getenv("FLASK_DEBUG", "false").strip().lower() == "true"
    logger.info("Starting local Flask server on port 5000 (debug=%s)", debug_enabled)
    app.run(host="0.0.0.0", port=5000, debug=debug_enabled)