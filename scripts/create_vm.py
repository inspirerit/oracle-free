"""Automated OCI Always Free ARM (VM.Standard.A1.Flex) instance creator.

Designed to run reliably inside GitHub Actions on a schedule or locally on
Windows/Linux with strict Always Free anti-billing guards, auto-discovery of
availability domains, Ubuntu 24.04 aarch64 images, and public subnets, plus
optional Telegram Bot notifications.
"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass, field
from datetime import datetime, timezone
import html
import json
import logging
import os
from pathlib import Path
import random
import re
import sys
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.error
import urllib.request

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional when running without python-dotenv
    load_dotenv = None  # type: ignore[assignment]


LOGGER = logging.getLogger("oci_create_vm")

DEFAULT_REGION = "ap-singapore-1"
DEFAULT_SHAPE = "VM.Standard.A1.Flex"
DEFAULT_OCPUS = 2
DEFAULT_MEMORY_GB = 12
DEFAULT_BOOT_VOLUME_GB = 50
DEFAULT_DISPLAY_NAME = "ubuntu-arm-free"
DEFAULT_OS_VERSION = "24.04"
DEFAULT_RETRY_INTERVAL_SECONDS = 60
DEFAULT_MAX_RUNTIME_SECONDS = 240
MAX_FREE_A1_OCPUS = 4
MAX_FREE_A1_MEMORY_GB = 24
MIN_FREE_BOOT_VOLUME_GB = 50
MAX_FREE_BOOT_VOLUME_GB = 200
MAX_RATE_LIMIT_BACKOFF_SECONDS = 300
IP_WAIT_TIMEOUT_SECONDS = 180
IP_POLL_INTERVAL_SECONDS = 5

VALID_SSH_KEY_PREFIXES = (
    "ssh-rsa ",
    "ssh-ed25519 ",
    "ecdsa-sha2-",
    "sk-ssh-",
    "sk-ecdsa-",
)

INACTIVE_INSTANCE_STATES = frozenset({"TERMINATED", "TERMINATING"})


class ConfigError(Exception):
    """Raised when configuration, secrets, or prerequisite OCI resources are invalid."""


@dataclass
class AppConfig:
    region: str = DEFAULT_REGION
    shape: str = DEFAULT_SHAPE
    ocpus: int = DEFAULT_OCPUS
    memory_gb: int = DEFAULT_MEMORY_GB
    boot_volume_gb: int = DEFAULT_BOOT_VOLUME_GB
    display_name: str = DEFAULT_DISPLAY_NAME
    os_version: str = DEFAULT_OS_VERSION
    ubuntu_minimal: bool = False
    assign_public_ip: bool = True
    enforce_free_tier_limits: bool = True
    dry_run: bool = False

    user_ocid: Optional[str] = None
    tenancy_ocid: Optional[str] = None
    fingerprint: Optional[str] = None
    private_key: Optional[str] = None
    private_key_file: Optional[str] = None
    key_passphrase: Optional[str] = None
    ssh_public_key: str = ""

    compartment_id: Optional[str] = None
    subnet_id: Optional[str] = None
    image_id: Optional[str] = None
    availability_domains: list[str] = field(default_factory=list)

    retry_interval_seconds: int = DEFAULT_RETRY_INTERVAL_SECONDS
    max_runtime_seconds: int = DEFAULT_MAX_RUNTIME_SECONDS

    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    telegram_thread_id: Optional[str] = None
    telegram_notify_errors: bool = True
    telegram_notify_out_of_capacity: bool = False
    telegram_heartbeat_interval_hours: int = 0


def _clean_env(environ: Mapping[str, str], key: str) -> Optional[str]:
    val = environ.get(key)
    if val is None:
        return None
    val = val.strip()
    return val if val else None


def _parse_bool(raw: Optional[str], default: bool, name: str) -> bool:
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "y", "on"}:
        return True
    if lowered in {"0", "false", "no", "n", "off"}:
        return False
    raise ConfigError(f"Biến {name} không hợp lệ (nhận giá trị boolean): {raw!r}")


def _parse_int(raw: Optional[str], default: int, name: str) -> int:
    if raw is None:
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Biến {name} phải là số nguyên: {raw!r}") from exc
    if not value.is_integer():
        raise ConfigError(f"Biến {name} phải là số nguyên: {raw!r}")
    return int(value)


def normalize_private_key(raw: str) -> str:
    """Normalize an OCI PEM private key from multiline, escaped \\n, or base64 input."""
    text = raw.strip()
    if not text:
        raise ConfigError("OCI_PRIVATE_KEY đang để trống.")

    # Normalize Windows/old Mac line endings and literal escaped newlines.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if "\\n" in text and "\n" not in text:
        text = text.replace("\\n", "\n")
    elif "\\n" in text and "-----BEGIN" in text:
        text = text.replace("\\n", "\n")

    if "BEGIN " not in text:
        compact = "".join(text.split())
        try:
            decoded_bytes = base64.b64decode(compact, validate=True)
            decoded = decoded_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise ConfigError(
                "OCI_PRIVATE_KEY không đúng định dạng PEM và cũng không phải base64 hợp lệ."
            ) from exc
        text = decoded.strip()

    if "-----BEGIN" not in text or "-----END" not in text:
        raise ConfigError(
            "OCI_PRIVATE_KEY thiếu header/footer PEM ('-----BEGIN ...' / '-----END ...')."
        )

    return text + "\n"


def _validate_ssh_public_key(key: str) -> str:
    lines = [
        line.strip()
        for line in key.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if line.strip()
    ]
    if not lines:
        raise ConfigError("Thiếu OCI_SSH_PUBLIC_KEY (hoặc OCI_SSH_PUBLIC_KEY_FILE).")
    for idx, line in enumerate(lines, start=1):
        if not any(line.startswith(prefix) for prefix in VALID_SSH_KEY_PREFIXES):
            raise ConfigError(
                f"Dòng #{idx} trong OCI_SSH_PUBLIC_KEY không đúng định dạng OpenSSH public key "
                "(phải bắt đầu bằng ssh-ed25519, ssh-rsa, ecdsa-sha2-, ...)."
            )
    return "\n".join(lines)


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Tự động tạo máy chủ Oracle Cloud Always Free (ARM VM.Standard.A1.Flex)."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ kiểm tra cấu hình, tự động tìm resource và gửi thử Telegram (không tạo VM).",
    )
    parser.add_argument("--ocpus", type=int, default=None, help="Số OCPU (1-4 cho Always Free).")
    parser.add_argument(
        "--memory-gb", type=int, default=None, help="Dung lượng RAM GB (1-24 cho Always Free)."
    )
    parser.add_argument(
        "--boot-volume-gb",
        type=int,
        default=None,
        help="Dung lượng ổ đĩa boot GB (50-200 cho Always Free).",
    )
    parser.add_argument("--display-name", type=str, default=None, help="Tên hiển thị của máy chủ.")
    parser.add_argument(
        "--max-runtime-seconds",
        type=int,
        default=None,
        help="Thời gian tối đa chạy vòng lặp retry (giây).",
    )
    parser.add_argument(
        "--retry-interval-seconds",
        type=int,
        default=None,
        help="Thời gian nghỉ giữa các lần thử (giây, tối thiểu 15).",
    )
    return parser.parse_args(argv)


def _validate_free_tier_limits(cfg: AppConfig) -> None:
    if not cfg.enforce_free_tier_limits:
        return
    if cfg.shape != DEFAULT_SHAPE:
        return

    if not (1 <= cfg.ocpus <= MAX_FREE_A1_OCPUS):
        raise ConfigError(
            f"OCI_OCPUS={cfg.ocpus} vượt giới hạn Always Free ({1}..{MAX_FREE_A1_OCPUS})."
        )
    if not (1 <= cfg.memory_gb <= MAX_FREE_A1_MEMORY_GB):
        raise ConfigError(
            f"OCI_MEMORY_GB={cfg.memory_gb} vượt giới hạn Always Free ({1}..{MAX_FREE_A1_MEMORY_GB})."
        )
    if cfg.memory_gb < cfg.ocpus or cfg.memory_gb > cfg.ocpus * 64:
        raise ConfigError(
            f"Tỷ lệ RAM/OCPU không hợp lệ cho VM.Standard.A1.Flex: "
            f"{cfg.memory_gb} GB / {cfg.ocpus} OCPU (phải nằm trong khoảng "
            f"{cfg.ocpus}..{cfg.ocpus * 64} GB)."
        )
    if not (MIN_FREE_BOOT_VOLUME_GB <= cfg.boot_volume_gb <= MAX_FREE_BOOT_VOLUME_GB):
        raise ConfigError(
            f"OCI_BOOT_VOLUME_GB={cfg.boot_volume_gb} nằm ngoài giới hạn Always Free "
            f"({MIN_FREE_BOOT_VOLUME_GB}..{MAX_FREE_BOOT_VOLUME_GB} GB)."
        )


def load_config(
    environ: Optional[Mapping[str, str]] = None,
    argv: Optional[Sequence[str]] = None,
) -> AppConfig:
    """Load, merge (CLI > env > defaults), and validate application configuration."""
    if environ is None:
        if load_dotenv is not None:
            load_dotenv()
        env: Mapping[str, str] = os.environ
    else:
        env = environ

    args = _parse_cli_args(argv)

    ssh_public_key_raw = _clean_env(env, "OCI_SSH_PUBLIC_KEY")
    ssh_public_key_file = _clean_env(env, "OCI_SSH_PUBLIC_KEY_FILE")
    if not ssh_public_key_raw and ssh_public_key_file:
        key_path = Path(ssh_public_key_file).expanduser()
        if not key_path.is_file():
            raise ConfigError(f"Không tìm thấy OCI_SSH_PUBLIC_KEY_FILE: {key_path}")
        ssh_public_key_raw = key_path.read_text(encoding="utf-8")

    ssh_public_key = _validate_ssh_public_key(ssh_public_key_raw or "")

    private_key_raw = _clean_env(env, "OCI_PRIVATE_KEY")
    private_key_normalized: Optional[str] = None
    if private_key_raw:
        private_key_normalized = normalize_private_key(private_key_raw)

    private_key_file = _clean_env(env, "OCI_PRIVATE_KEY_FILE")
    if private_key_file:
        expanded = Path(private_key_file).expanduser()
        if not expanded.is_file():
            raise ConfigError(f"Không tìm thấy OCI_PRIVATE_KEY_FILE: {expanded}")
        private_key_file = str(expanded)

    ads_raw = _clean_env(env, "OCI_AVAILABILITY_DOMAINS")
    availability_domains = (
        [item.strip() for item in ads_raw.split(",") if item.strip()] if ads_raw else []
    )

    ocpus = args.ocpus if args.ocpus is not None else _parse_int(_clean_env(env, "OCI_OCPUS"), DEFAULT_OCPUS, "OCI_OCPUS")
    memory_gb = (
        args.memory_gb
        if args.memory_gb is not None
        else _parse_int(_clean_env(env, "OCI_MEMORY_GB"), DEFAULT_MEMORY_GB, "OCI_MEMORY_GB")
    )
    boot_volume_gb = (
        args.boot_volume_gb
        if args.boot_volume_gb is not None
        else _parse_int(
            _clean_env(env, "OCI_BOOT_VOLUME_GB"), DEFAULT_BOOT_VOLUME_GB, "OCI_BOOT_VOLUME_GB"
        )
    )
    display_name = args.display_name or _clean_env(env, "OCI_DISPLAY_NAME") or DEFAULT_DISPLAY_NAME
    retry_interval_seconds = (
        args.retry_interval_seconds
        if args.retry_interval_seconds is not None
        else _parse_int(
            _clean_env(env, "OCI_RETRY_INTERVAL_SECONDS"),
            DEFAULT_RETRY_INTERVAL_SECONDS,
            "OCI_RETRY_INTERVAL_SECONDS",
        )
    )
    max_runtime_seconds = (
        args.max_runtime_seconds
        if args.max_runtime_seconds is not None
        else _parse_int(
            _clean_env(env, "OCI_MAX_RUNTIME_SECONDS"),
            DEFAULT_MAX_RUNTIME_SECONDS,
            "OCI_MAX_RUNTIME_SECONDS",
        )
    )

    dry_run = bool(args.dry_run) or _parse_bool(_clean_env(env, "OCI_DRY_RUN"), False, "OCI_DRY_RUN")

    cfg = AppConfig(
        region=_clean_env(env, "OCI_REGION") or DEFAULT_REGION,
        shape=_clean_env(env, "OCI_SHAPE") or DEFAULT_SHAPE,
        ocpus=ocpus,
        memory_gb=memory_gb,
        boot_volume_gb=boot_volume_gb,
        display_name=display_name,
        os_version=_clean_env(env, "OCI_OS_VERSION") or DEFAULT_OS_VERSION,
        ubuntu_minimal=_parse_bool(
            _clean_env(env, "OCI_UBUNTU_MINIMAL"), False, "OCI_UBUNTU_MINIMAL"
        ),
        assign_public_ip=_parse_bool(
            _clean_env(env, "OCI_ASSIGN_PUBLIC_IP"), True, "OCI_ASSIGN_PUBLIC_IP"
        ),
        enforce_free_tier_limits=_parse_bool(
            _clean_env(env, "OCI_ENFORCE_FREE_TIER_LIMITS"), True, "OCI_ENFORCE_FREE_TIER_LIMITS"
        ),
        dry_run=dry_run,
        user_ocid=_clean_env(env, "OCI_USER_OCID"),
        tenancy_ocid=_clean_env(env, "OCI_TENANCY_OCID"),
        fingerprint=_clean_env(env, "OCI_FINGERPRINT"),
        private_key=private_key_normalized,
        private_key_file=private_key_file,
        key_passphrase=_clean_env(env, "OCI_KEY_PASSPHRASE"),
        ssh_public_key=ssh_public_key,
        compartment_id=_clean_env(env, "OCI_COMPARTMENT_ID"),
        subnet_id=_clean_env(env, "OCI_SUBNET_ID"),
        image_id=_clean_env(env, "OCI_IMAGE_ID"),
        availability_domains=availability_domains,
        retry_interval_seconds=retry_interval_seconds,
        max_runtime_seconds=max_runtime_seconds,
        telegram_bot_token=_clean_env(env, "TELEGRAM_BOT_TOKEN"),
        telegram_chat_id=_clean_env(env, "TELEGRAM_CHAT_ID"),
        telegram_thread_id=_clean_env(env, "TELEGRAM_THREAD_ID"),
        telegram_notify_errors=_parse_bool(
            _clean_env(env, "TELEGRAM_NOTIFY_ERRORS"), True, "TELEGRAM_NOTIFY_ERRORS"
        ),
        telegram_notify_out_of_capacity=_parse_bool(
            _clean_env(env, "TELEGRAM_NOTIFY_OUT_OF_CAPACITY"),
            False,
            "TELEGRAM_NOTIFY_OUT_OF_CAPACITY",
        ),
        telegram_heartbeat_interval_hours=_parse_int(
            _clean_env(env, "TELEGRAM_HEARTBEAT_INTERVAL_HOURS"),
            0,
            "TELEGRAM_HEARTBEAT_INTERVAL_HOURS",
        ),
    )

    if cfg.retry_interval_seconds < 15:
        raise ConfigError(
            f"OCI_RETRY_INTERVAL_SECONDS={cfg.retry_interval_seconds} quá thấp (tối thiểu 15 giây để tránh bị OCI giới hạn 429)."
        )
    if cfg.max_runtime_seconds < 0:
        raise ConfigError(f"OCI_MAX_RUNTIME_SECONDS không được âm: {cfg.max_runtime_seconds}.")
    if not (0 <= cfg.telegram_heartbeat_interval_hours <= 24):
        raise ConfigError(
            f"TELEGRAM_HEARTBEAT_INTERVAL_HOURS={cfg.telegram_heartbeat_interval_hours} "
            "không hợp lệ (chỉ nhận 0..24; 0 = tắt)."
        )

    _validate_free_tier_limits(cfg)
    return cfg


def _import_oci() -> Any:
    try:
        import oci  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ConfigError(
            "Chưa cài đặt thư viện 'oci'. Vui lòng chạy: pip install -r requirements.txt"
        ) from exc
    return oci


def build_oci_sdk_config(cfg: AppConfig, oci_module: Any = None) -> dict[str, Any]:
    """Build and validate an OCI SDK config dictionary from env vars or ~/.oci/config."""
    oci_mod = oci_module or _import_oci()

    has_any_env_cred = any(
        [cfg.user_ocid, cfg.tenancy_ocid, cfg.fingerprint, cfg.private_key, cfg.private_key_file]
    )

    if has_any_env_cred:
        missing = []
        if not cfg.user_ocid:
            missing.append("OCI_USER_OCID")
        if not cfg.tenancy_ocid:
            missing.append("OCI_TENANCY_OCID")
        if not cfg.fingerprint:
            missing.append("OCI_FINGERPRINT")
        if not cfg.private_key and not cfg.private_key_file:
            missing.append("OCI_PRIVATE_KEY (hoặc OCI_PRIVATE_KEY_FILE)")
        if missing:
            raise ConfigError("Thiếu biến xác thực OCI: " + ", ".join(missing))

        sdk_config: dict[str, Any] = {
            "user": cfg.user_ocid,
            "tenancy": cfg.tenancy_ocid,
            "fingerprint": cfg.fingerprint,
            "region": cfg.region,
        }
        # Omit key_file when using in-memory key_content so validate_config passes cleanly.
        if cfg.private_key:
            sdk_config["key_content"] = cfg.private_key
        elif cfg.private_key_file:
            sdk_config["key_file"] = cfg.private_key_file

        if cfg.key_passphrase:
            sdk_config["pass_phrase"] = cfg.key_passphrase
    else:
        try:
            sdk_config = oci_mod.config.from_file()
        except Exception as exc:
            raise ConfigError(
                "Không tìm thấy biến môi trường OCI lẫn file ~/.oci/config. "
                "Vui lòng thiết lập OCI_USER_OCID, OCI_TENANCY_OCID, OCI_FINGERPRINT, OCI_PRIVATE_KEY."
            ) from exc
        if cfg.region:
            sdk_config["region"] = cfg.region

    try:
        oci_mod.config.validate_config(sdk_config)
    except Exception as exc:
        raise ConfigError(f"Cấu hình OCI SDK không hợp lệ: {exc}") from exc

    return sdk_config


_OCID_RE = re.compile(r"ocid1\.[A-Za-z0-9._-]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _redact_sensitive(text: str) -> str:
    """Redact OCIDs and IPv4 addresses before emitting to public CI logs or summaries."""
    redacted = _OCID_RE.sub("[REDACTED_OCID]", str(text))
    return _IPV4_RE.sub("[REDACTED_IP]", redacted)


def _public_ad_label(ad: str) -> str:
    """Strip tenant-specific prefix (e.g. 'AbCd:') from an Availability Domain name."""
    return ad.split(":", 1)[-1] if ":" in ad else ad


def should_send_heartbeat(
    interval_hours: int,
    started_utc: datetime,
    window_minutes: int = 5,
) -> bool:
    """Return True when a stateless cron run started inside an N-hour heartbeat window."""
    if interval_hours <= 0:
        return False
    return started_utc.hour % interval_hours == 0 and 0 <= started_utc.minute < window_minutes


def parse_telegram_target(
    raw_chat_id: str,
    raw_thread_id: Optional[str] = None,
) -> tuple[str, Optional[int]]:
    """Parse Telegram chat_id and optional forum topic (message_thread_id).

    Supports:
    - Plain chat ID: "123456789" or "-1001234567890"
    - Supergroup topic shorthand: "1234567890/42" or "-1001234567890/42"
    - Telegram message link prefix: "https://t.me/c/1234567890/42"
    - Separate TELEGRAM_THREAD_ID variable: raw_thread_id="42"
    """
    text = raw_chat_id.strip()
    if not text:
        raise ConfigError("TELEGRAM_CHAT_ID đang để trống.")

    had_c_link = False
    for prefix in ("https://t.me/c/", "http://t.me/c/", "t.me/c/"):
        if text.lower().startswith(prefix):
            text = text[len(prefix) :].strip("/")
            had_c_link = True
            break

    thread_id: Optional[int] = None
    if "/" in text:
        parts = [p.strip() for p in text.split("/") if p.strip()]
        if len(parts) != 2:
            raise ConfigError(
                f"TELEGRAM_CHAT_ID không hợp lệ: {raw_chat_id!r} (định dạng topic: '<chat_id>/<topic_id>')."
            )
        chat_part, topic_part = parts
        if not topic_part.isdigit() or int(topic_part) <= 0:
            raise ConfigError(
                f"Topic ID trong TELEGRAM_CHAT_ID không hợp lệ: {topic_part!r} (phải là số nguyên dương)."
            )
        thread_id = int(topic_part)
        if chat_part.isdigit():
            chat_id = f"-100{chat_part}"
        else:
            chat_id = chat_part
    else:
        chat_id = f"-100{text}" if had_c_link and text.isdigit() else text

    if raw_thread_id is not None and raw_thread_id.strip():
        t_raw = raw_thread_id.strip()
        if not t_raw.isdigit() or int(t_raw) <= 0:
            raise ConfigError(
                f"TELEGRAM_THREAD_ID không hợp lệ: {raw_thread_id!r} (phải là số nguyên dương)."
            )
        parsed_thread = int(t_raw)
        if thread_id is not None and thread_id != parsed_thread:
            raise ConfigError(
                f"Topic ID trong TELEGRAM_CHAT_ID ({thread_id}) không khớp với "
                f"TELEGRAM_THREAD_ID ({parsed_thread})."
            )
        thread_id = parsed_thread

    return chat_id, thread_id


def send_telegram_message(cfg: AppConfig, html_message: str, timeout: int = 15) -> bool:
    """Send an HTML-formatted message to Telegram Bot API. Never raises."""
    if not cfg.telegram_bot_token or not cfg.telegram_chat_id:
        return False

    try:
        chat_id, thread_id = parse_telegram_target(cfg.telegram_chat_id, cfg.telegram_thread_id)
    except ConfigError as exc:
        LOGGER.warning("Cấu hình TELEGRAM_CHAT_ID/TELEGRAM_THREAD_ID không hợp lệ: %s", exc)
        return False

    url = f"https://api.telegram.org/bot{cfg.telegram_bot_token}/sendMessage"
    payload: dict[str, Any] = {
        "chat_id": chat_id,
        "text": html_message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if thread_id is not None:
        payload["message_thread_id"] = thread_id

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if 200 <= status < 300:
                LOGGER.info("Đã gửi thông báo Telegram thành công.")
                return True
            LOGGER.warning("Telegram API trả về HTTP %s.", status)
            return False
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            body = ""
        LOGGER.warning(
            "Gửi Telegram thất bại (HTTP %s): %s %s",
            exc.code,
            exc.reason,
            _redact_sensitive(body[:300]),
        )
        return False
    except Exception as exc:
        LOGGER.warning("Gửi Telegram thất bại: %s", exc.__class__.__name__)
        return False


def write_github_output(values: Mapping[str, str]) -> None:
    """Write key=value outputs to GITHUB_OUTPUT if running inside GitHub Actions."""
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    try:
        with open(output_path, "a", encoding="utf-8") as fh:
            for key, value in values.items():
                sanitized = str(value).replace("\r", " ").replace("\n", " ")
                fh.write(f"{key}={sanitized}\n")
    except OSError as exc:
        LOGGER.warning("Không ghi được GITHUB_OUTPUT: %s", exc)


def append_github_summary(markdown: str) -> None:
    """Append markdown report to GITHUB_STEP_SUMMARY if running inside GitHub Actions."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(markdown.rstrip() + "\n\n")
    except OSError as exc:
        LOGGER.warning("Không ghi được GITHUB_STEP_SUMMARY: %s", exc)


def discover_availability_domains(
    identity_client: Any,
    tenancy_id: str,
    override_ads: Sequence[str],
) -> list[str]:
    """Return configured availability domains or auto-discover all ADs in the tenancy."""
    if override_ads:
        return list(override_ads)
    response = identity_client.list_availability_domains(tenancy_id)
    ads = [ad.name for ad in response.data if getattr(ad, "name", None)]
    if not ads:
        raise ConfigError("Không tìm thấy Availability Domain nào trong tenancy.")
    return ads


def discover_ubuntu_image(
    compute_client: Any,
    compartment_id: str,
    shape: str,
    os_version: str,
    prefer_minimal: bool,
    override_image_id: Optional[str],
    oci_module: Any = None,
) -> tuple[str, str]:
    """Find the newest compatible Canonical Ubuntu image (Standard or Minimal)."""
    if override_image_id:
        img = compute_client.get_image(override_image_id).data
        return img.id, getattr(img, "display_name", override_image_id)

    oci_mod = oci_module or _import_oci()
    images = oci_mod.pagination.list_call_get_all_results(
        compute_client.list_images,
        compartment_id=compartment_id,
        shape=shape,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data

    candidates = []
    for img in images:
        os_name = (getattr(img, "operating_system", "") or "").lower()
        img_os_version = str(getattr(img, "operating_system_version", "") or "")
        display_name = getattr(img, "display_name", "") or ""
        display_lower = display_name.lower()

        if "ubuntu" not in os_name:
            continue
        if not img_os_version.startswith(os_version):
            continue
        if "gpu" in display_lower:
            continue
        candidates.append(img)

    if not candidates:
        raise ConfigError(
            f"Không tìm thấy image Canonical Ubuntu {os_version} tương thích với shape {shape}."
        )

    minimal_imgs = [img for img in candidates if "minimal" in (img.display_name or "").lower()]
    standard_imgs = [img for img in candidates if "minimal" not in (img.display_name or "").lower()]

    if prefer_minimal:
        chosen = minimal_imgs[0] if minimal_imgs else standard_imgs[0]
    else:
        chosen = standard_imgs[0] if standard_imgs else minimal_imgs[0]

    return chosen.id, chosen.display_name


def discover_subnet(
    network_client: Any,
    compartment_id: str,
    assign_public_ip: bool,
    target_ads: Sequence[str],
    override_subnet_id: Optional[str],
    oci_module: Any = None,
) -> tuple[str, str, Optional[str]]:
    """Validate an overridden subnet or auto-discover a suitable subnet in compartment."""
    if override_subnet_id:
        subnet = network_client.get_subnet(override_subnet_id).data
        prohibit_public = bool(getattr(subnet, "prohibit_public_ip_on_vnic", False))
        if assign_public_ip and prohibit_public:
            raise ConfigError(
                "Subnet đã chỉ định là private subnet "
                "(prohibit_public_ip_on_vnic=True) nên không thể gán public IP."
            )
        return subnet.id, subnet.display_name, getattr(subnet, "availability_domain", None)

    oci_mod = oci_module or _import_oci()
    subnets = oci_mod.pagination.list_call_get_all_results(
        network_client.list_subnets,
        compartment_id=compartment_id,
    ).data

    eligible = []
    for subnet in subnets:
        state = (getattr(subnet, "lifecycle_state", "") or "").upper()
        if state and state != "AVAILABLE":
            continue
        prohibit_public = bool(getattr(subnet, "prohibit_public_ip_on_vnic", False))
        if assign_public_ip and prohibit_public:
            continue
        eligible.append(subnet)

    if not eligible:
        kind = "public subnet" if assign_public_ip else "subnet"
        raise ConfigError(
            f"Không tìm thấy {kind} AVAILABLE nào trong compartment hiện tại. "
            "Hãy vào OCI Console -> Networking -> Virtual Cloud Networks -> Actions -> "
            "'Start VCN Wizard' -> 'Create VCN with Internet Connectivity' để tạo nhanh VCN + Public Subnet."
        )

    # Prefer regional subnets (availability_domain is None) so any AD can be targeted.
    regional = [s for s in eligible if not getattr(s, "availability_domain", None)]
    if regional:
        chosen = regional[0]
        return chosen.id, chosen.display_name, None

    matching_ad = [s for s in eligible if getattr(s, "availability_domain", None) in target_ads]
    chosen = matching_ad[0] if matching_ad else eligible[0]
    return chosen.id, chosen.display_name, getattr(chosen, "availability_domain", None)


def check_existing_instances(
    compute_client: Any,
    compartment_id: str,
    cfg: AppConfig,
    oci_module: Any = None,
) -> tuple[str, dict[str, Any]]:
    """Check for existing matching instance or Always Free A1 quota exhaustion."""
    oci_mod = oci_module or _import_oci()
    instances = oci_mod.pagination.list_call_get_all_results(
        compute_client.list_instances,
        compartment_id=compartment_id,
    ).data

    used_ocpus = 0.0
    used_memory_gb = 0.0
    active_count = 0

    for inst in instances:
        state = (getattr(inst, "lifecycle_state", "") or "").upper()
        if state in INACTIVE_INSTANCE_STATES:
            continue
        active_count += 1

        if getattr(inst, "display_name", None) == cfg.display_name:
            return (
                "already_exists",
                {
                    "instance_id": getattr(inst, "id", ""),
                    "display_name": getattr(inst, "display_name", ""),
                    "lifecycle_state": state,
                    "availability_domain": getattr(inst, "availability_domain", ""),
                },
            )

        if getattr(inst, "shape", None) == DEFAULT_SHAPE:
            shape_cfg = getattr(inst, "shape_config", None)
            if shape_cfg is not None:
                used_ocpus += float(getattr(shape_cfg, "ocpus", 0) or 0)
                used_memory_gb += float(getattr(shape_cfg, "memory_in_gbs", 0) or 0)

    if cfg.enforce_free_tier_limits and cfg.shape == DEFAULT_SHAPE:
        if (
            used_ocpus + cfg.ocpus > MAX_FREE_A1_OCPUS
            or used_memory_gb + cfg.memory_gb > MAX_FREE_A1_MEMORY_GB
        ):
            return (
                "quota_exceeded",
                {
                    "used_ocpus": used_ocpus,
                    "used_memory_gb": used_memory_gb,
                    "requested_ocpus": cfg.ocpus,
                    "requested_memory_gb": cfg.memory_gb,
                    "max_ocpus": MAX_FREE_A1_OCPUS,
                    "max_memory_gb": MAX_FREE_A1_MEMORY_GB,
                },
            )

    return (
        "ok",
        {
            "used_ocpus": used_ocpus,
            "used_memory_gb": used_memory_gb,
            "active_count": active_count,
        },
    )


def classify_service_error(exc: Any) -> str:
    """Classify an OCI ServiceError into capacity, rate_limit, transient, or fatal."""
    status = getattr(exc, "status", None)
    code = str(getattr(exc, "code", "") or "")
    message = str(getattr(exc, "message", "") or str(exc))
    combined = f"{code} {message}".lower()

    if status == 500 and ("out of host capacity" in combined or "out of capacity" in combined):
        return "capacity"
    if status == 429 or code == "TooManyRequests":
        return "rate_limit"
    if status in {500, 502, 503, 504}:
        return "transient"
    return "fatal"


def wait_for_instance_ips(
    compute_client: Any,
    network_client: Any,
    compartment_id: str,
    instance_id: str,
    assign_public_ip: bool,
    timeout_seconds: int = IP_WAIT_TIMEOUT_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    oci_module: Any = None,
) -> tuple[Optional[str], Optional[str]]:
    """Poll VNIC attachments until private (and public, if requested) IP is assigned."""
    oci_mod = oci_module or _import_oci()
    deadline = monotonic_fn() + max(timeout_seconds, 0)
    public_ip: Optional[str] = None
    private_ip: Optional[str] = None

    while True:
        try:
            attachments = oci_mod.pagination.list_call_get_all_results(
                compute_client.list_vnic_attachments,
                compartment_id=compartment_id,
                instance_id=instance_id,
            ).data
            for att in attachments:
                vnic_id = getattr(att, "vnic_id", None)
                if not vnic_id:
                    continue
                vnic = network_client.get_vnic(vnic_id).data
                private_ip = getattr(vnic, "private_ip", None) or private_ip
                public_ip = getattr(vnic, "public_ip", None) or public_ip
        except Exception as exc:
            LOGGER.warning(
                "Đang chờ lấy IP của instance mới (lỗi tạm): %s",
                _redact_sensitive(str(exc)),
            )

        if private_ip and (not assign_public_ip or public_ip):
            return public_ip, private_ip

        if monotonic_fn() >= deadline:
            return public_ip, private_ip

        sleep_fn(IP_POLL_INTERVAL_SECONDS)


def _format_error_alert(title: str, detail: str, region: str) -> str:
    return (
        f"<b>{html.escape(title)}</b>\n"
        f"Region: <code>{html.escape(region)}</code>\n"
        f"Chi tiết: <code>{html.escape(detail)}</code>"
    )


def _create_clients(sdk_config: dict[str, Any], oci_module: Any) -> dict[str, Any]:
    return {
        "identity": oci_module.identity.IdentityClient(sdk_config),
        "compute": oci_module.core.ComputeClient(sdk_config),
        "network": oci_module.core.VirtualNetworkClient(sdk_config),
    }


def _build_launch_details(
    cfg: AppConfig,
    compartment_id: str,
    availability_domain: str,
    image_id: str,
    subnet_id: str,
    oci_module: Any,
) -> Any:
    models = oci_module.core.models
    source_details = models.InstanceSourceViaImageDetails(
        source_type="image",
        image_id=image_id,
        boot_volume_size_in_gbs=cfg.boot_volume_gb,
    )
    vnic_details = models.CreateVnicDetails(
        subnet_id=subnet_id,
        assign_public_ip=cfg.assign_public_ip,
        display_name=f"{cfg.display_name}-vnic",
    )
    shape_config = models.LaunchInstanceShapeConfigDetails(
        ocpus=float(cfg.ocpus),
        memory_in_gbs=float(cfg.memory_gb),
    )
    return models.LaunchInstanceDetails(
        compartment_id=compartment_id,
        availability_domain=availability_domain,
        display_name=cfg.display_name,
        shape=cfg.shape,
        shape_config=shape_config,
        source_details=source_details,
        create_vnic_details=vnic_details,
        metadata={"ssh_authorized_keys": cfg.ssh_public_key},
    )


def run_job(
    cfg: AppConfig,
    clients: Optional[dict[str, Any]] = None,
    oci_module: Any = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    notify_fn: Callable[[AppConfig, str], bool] = send_telegram_message,
    now_utc_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> int:
    """Execute discovery, quota checks, dry-run, or retry loop to create the OCI VM."""
    oci_mod = oci_module or _import_oci()
    sdk_config = build_oci_sdk_config(cfg, oci_module=oci_mod) if clients is None else {
        "tenancy": cfg.tenancy_ocid or "ocid1.tenancy.oc1..mock",
        "region": cfg.region,
    }
    tenancy_id = sdk_config["tenancy"]
    compartment_id = cfg.compartment_id or tenancy_id

    active_clients = clients if clients is not None else _create_clients(sdk_config, oci_mod)
    identity_client = active_clients["identity"]
    compute_client = active_clients["compute"]
    network_client = active_clients["network"]

    LOGGER.info(
        "Bắt đầu kiểm tra OCI region=%s shape=%s (%d OCPU / %d GB RAM / %d GB boot) dry_run=%s",
        cfg.region,
        cfg.shape,
        cfg.ocpus,
        cfg.memory_gb,
        cfg.boot_volume_gb,
        cfg.dry_run,
    )

    try:
        availability_domains = discover_availability_domains(
            identity_client, tenancy_id, cfg.availability_domains
        )
        image_id, image_name = discover_ubuntu_image(
            compute_client,
            compartment_id,
            cfg.shape,
            cfg.os_version,
            cfg.ubuntu_minimal,
            cfg.image_id,
            oci_module=oci_mod,
        )
        subnet_id, subnet_name, subnet_ad = discover_subnet(
            network_client,
            compartment_id,
            cfg.assign_public_ip,
            availability_domains,
            cfg.subnet_id,
            oci_module=oci_mod,
        )
        status, status_info = check_existing_instances(
            compute_client, compartment_id, cfg, oci_module=oci_mod
        )
    except ConfigError:
        raise
    except oci_mod.exceptions.ServiceError as exc:
        detail = f"HTTP {getattr(exc, 'status', '?')} {getattr(exc, 'code', '')}: {getattr(exc, 'message', exc)}"
        safe_detail = _redact_sensitive(detail)
        LOGGER.error("Lỗi API OCI khi kiểm tra resource: %s", safe_detail)
        if cfg.telegram_notify_errors:
            notify_fn(cfg, _format_error_alert("OCI Error (Discovery)", detail, cfg.region))
        append_github_summary(f"### OCI Discovery Error\n- `{safe_detail}`")
        return 1

    target_ads = [subnet_ad] if subnet_ad else availability_domains
    public_ad_labels = [_public_ad_label(ad) for ad in target_ads]
    LOGGER.info("Availability Domains sẽ thử: %s", ", ".join(public_ad_labels))
    LOGGER.info("Image đã chọn: %s", image_name)
    LOGGER.info("Đã tìm thấy subnet phù hợp (assign_public_ip=%s).", cfg.assign_public_ip)

    if status == "already_exists":
        inst_state = status_info.get("lifecycle_state", "")
        LOGGER.info(
            "Máy chủ '%s' đã tồn tại (state=%s). Không tạo thêm.",
            cfg.display_name,
            inst_state,
        )
        if not cfg.dry_run:
            write_github_output({"already_satisfied": "true"})
        append_github_summary(
            f"### OCI Always Free VM: Đã tồn tại\n"
            f"- Display name: `{cfg.display_name}`\n"
            f"- State: `{inst_state}`"
        )
        return 0

    if status == "quota_exceeded":
        msg = (
            f"Tài khoản đang dùng {status_info['used_ocpus']:.0f} OCPU / "
            f"{status_info['used_memory_gb']:.0f} GB RAM (A1.Flex). "
            f"Yêu cầu thêm {status_info['requested_ocpus']} OCPU / "
            f"{status_info['requested_memory_gb']} GB RAM sẽ vượt giới hạn Always Free "
            f"({status_info['max_ocpus']} OCPU / {status_info['max_memory_gb']} GB RAM)."
        )
        LOGGER.warning("%s Dừng để tránh phát sinh chi phí.", msg)
        if not cfg.dry_run:
            notify_fn(
                cfg,
                _format_error_alert("OCI Always Free: Vượt quota A1.Flex", msg, cfg.region),
            )
            write_github_output({"quota_blocked": "true"})
        append_github_summary(f"### OCI Always Free Quota Blocked\n- {msg}")
        return 0

    if cfg.dry_run:
        summary = (
            "### OCI Dry Run Thành Công\n"
            f"- Region: `{cfg.region}`\n"
            f"- Shape: `{cfg.shape}` ({cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM / {cfg.boot_volume_gb} GB boot)\n"
            f"- Image: `{image_name}`\n"
            f"- Subnet: `Đã tìm thấy (assign_public_ip={cfg.assign_public_ip})`\n"
            f"- Availability Domains: `{', '.join(public_ad_labels)}`\n"
            f"- A1.Flex đang dùng: `{status_info['used_ocpus']:.0f} OCPU / {status_info['used_memory_gb']:.0f} GB RAM`\n"
            "- Lưu ý: Chi tiết OCID/Subnet/Telegram đã được ẩn khỏi log công khai và gửi riêng qua Telegram."
        )
        LOGGER.info("DRY RUN hoàn tất — không gọi launch_instance.")
        telegram_text = (
            "<b>[DRY RUN] Kiểm tra cấu hình OCI thành công</b>\n"
            f"Region: <code>{html.escape(cfg.region)}</code>\n"
            f"Tên máy: <code>{html.escape(cfg.display_name)}</code>\n"
            f"Cấu hình: <code>{cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM / {cfg.boot_volume_gb} GB boot</code>\n"
            f"Image: <code>{html.escape(image_name)}</code>\n"
            f"Subnet: <code>{html.escape(subnet_name)}</code>\n"
            f"AD: <code>{html.escape(', '.join(target_ads))}</code>\n"
            "Không có máy chủ nào được tạo trong chế độ dry run."
        )
        notify_fn(cfg, telegram_text)
        append_github_summary(summary)
        return 0

    start_time = monotonic_fn()
    run_started_utc = now_utc_fn()
    deadline = start_time + cfg.max_runtime_seconds
    attempts = 0
    rate_limit_hits = 0

    while True:
        stop_loop = False
        for ad in target_ads:
            ad_label = _public_ad_label(ad)
            attempts += 1
            LOGGER.info("Lần thử #%d tại %s...", attempts, ad_label)
            launch_details = _build_launch_details(
                cfg, compartment_id, ad, image_id, subnet_id, oci_mod
            )

            try:
                response = compute_client.launch_instance(launch_details)
                instance = response.data
                instance_id = instance.id
                inst_state = getattr(instance, "lifecycle_state", "PROVISIONING")
                LOGGER.info(
                    "TẠO MÁY CHỦ THÀNH CÔNG tại %s (state=%s)! Chi tiết IP/OCID đã được gửi qua Telegram.",
                    ad_label,
                    inst_state,
                )

                public_ip, private_ip = wait_for_instance_ips(
                    compute_client,
                    network_client,
                    compartment_id,
                    instance_id,
                    cfg.assign_public_ip,
                    timeout_seconds=IP_WAIT_TIMEOUT_SECONDS,
                    sleep_fn=sleep_fn,
                    monotonic_fn=monotonic_fn,
                    oci_module=oci_mod,
                )

                ip_display = public_ip or "(đang cấp phát)"
                ssh_line = f"ssh ubuntu@{public_ip}" if public_ip else "Kiểm tra IP trong OCI Console"

                telegram_text = (
                    "<b>Tạo máy chủ Oracle Cloud Free Tier thành công!</b>\n"
                    f"Tên: <code>{html.escape(cfg.display_name)}</code>\n"
                    f"Region: <code>{html.escape(cfg.region)}</code>\n"
                    f"AD: <code>{html.escape(ad)}</code>\n"
                    f"Cấu hình: <code>{html.escape(cfg.shape)} ({cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM / {cfg.boot_volume_gb} GB boot)</code>\n"
                    f"Image: <code>{html.escape(image_name)}</code>\n"
                    f"Public IP: <code>{html.escape(ip_display)}</code>\n"
                    f"Private IP: <code>{html.escape(private_ip or 'N/A')}</code>\n"
                    f"OCID: <code>{html.escape(instance_id)}</code>\n"
                    f"SSH: <code>{html.escape(ssh_line)}</code>"
                )
                notify_fn(cfg, telegram_text)

                write_github_output({"instance_created": "true"})
                append_github_summary(
                    f"### Tạo máy chủ thành công\n"
                    f"- Display name: `{cfg.display_name}`\n"
                    f"- Region / AD: `{cfg.region}` / `{ad_label}`\n"
                    f"- Shape: `{cfg.shape}` ({cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM / {cfg.boot_volume_gb} GB)\n"
                    f"- Image: `{image_name}`\n"
                    f"- Số lần thử: `{attempts}`\n"
                    f"- Chi tiết Public IP, Private IP, Instance OCID và lệnh SSH đã được gửi riêng qua Telegram."
                )
                return 0

            except oci_mod.exceptions.ServiceError as exc:
                kind = classify_service_error(exc)
                status_code = getattr(exc, "status", "?")
                err_code = getattr(exc, "code", "")
                err_msg = getattr(exc, "message", str(exc))
                safe_err_msg = _redact_sensitive(err_msg)

                if kind == "capacity":
                    rate_limit_hits = 0
                    LOGGER.info(
                        "Hết slot tại %s (HTTP %s %s): %s",
                        ad_label,
                        status_code,
                        err_code,
                        safe_err_msg,
                    )
                    wait_seconds = float(cfg.retry_interval_seconds)
                elif kind == "rate_limit":
                    rate_limit_hits += 1
                    wait_seconds = float(
                        min(
                            cfg.retry_interval_seconds * (2 ** min(rate_limit_hits, 4)),
                            MAX_RATE_LIMIT_BACKOFF_SECONDS,
                        )
                    )
                    LOGGER.warning(
                        "Bị giới hạn tốc độ OCI (HTTP 429 %s). Backoff %.0fs.",
                        err_code,
                        wait_seconds,
                    )
                elif kind == "transient":
                    LOGGER.warning(
                        "Lỗi tạm thời từ OCI (HTTP %s %s): %s. Sẽ thử lại.",
                        status_code,
                        err_code,
                        safe_err_msg,
                    )
                    wait_seconds = float(cfg.retry_interval_seconds)
                else:
                    detail = f"HTTP {status_code} {err_code}: {err_msg}"
                    safe_detail = _redact_sensitive(detail)
                    LOGGER.error("Lỗi nghiêm trọng không thể retry: %s", safe_detail)
                    if cfg.telegram_notify_errors:
                        notify_fn(
                            cfg,
                            _format_error_alert("OCI Launch Error (Fatal)", detail, cfg.region),
                        )
                    append_github_summary(
                        f"### OCI Launch Error (Fatal)\n- AD: `{ad_label}`\n- `{safe_detail}`"
                    )
                    return 1

            except Exception as exc:
                LOGGER.warning(
                    "Lỗi mạng/tạm thời khi gọi launch_instance tại %s: %s",
                    ad_label,
                    _redact_sensitive(str(exc)),
                )
                wait_seconds = float(cfg.retry_interval_seconds)

            remaining = deadline - monotonic_fn()
            jitter = random.uniform(0, 5) if sleep_fn is time.sleep else 0.0
            sleep_duration = wait_seconds + jitter
            if remaining <= sleep_duration:
                stop_loop = True
                break
            LOGGER.info("Nghỉ %.1f giây trước lần thử tiếp theo...", sleep_duration)
            sleep_fn(sleep_duration)

        if stop_loop or monotonic_fn() >= deadline:
            break

    elapsed = monotonic_fn() - start_time
    LOGGER.info(
        "Chưa có slot sau %d lần thử (%.1f giây). Thoát mã 0 để lần lịch chạy kế tiếp thử lại.",
        attempts,
        elapsed,
    )
    if cfg.telegram_notify_out_of_capacity:
        notify_fn(
            cfg,
            (
                "<b>OCI: Chưa có slot trống</b>\n"
                f"Region: <code>{html.escape(cfg.region)}</code>\n"
                f"Đã thử: <code>{attempts}</code> lần trong <code>{elapsed:.0f}s</code>."
            ),
        )
    elif should_send_heartbeat(cfg.telegram_heartbeat_interval_hours, run_started_utc):
        notify_fn(
            cfg,
            (
                "<b>[Heartbeat] Job săn Oracle Cloud Free Tier vẫn đang chạy</b>\n"
                f"Region: <code>{html.escape(cfg.region)}</code>\n"
                f"Cấu hình: <code>{html.escape(cfg.shape)} ({cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM / {cfg.boot_volume_gb} GB boot)</code>\n"
                f"Lượt vừa rồi: <code>{attempts}</code> lần thử trong <code>{elapsed:.0f}s</code> (chưa có slot trống).\n"
                f"Sẽ báo lại sau mỗi <code>{cfg.telegram_heartbeat_interval_hours}</code> tiếng hoặc ngay khi tạo thành công."
            ),
        )
    write_github_output(
        {
            "instance_created": "false",
            "attempts": str(attempts),
        }
    )
    append_github_summary(
        f"### Chưa có slot trống (Out of host capacity)\n"
        f"- Region: `{cfg.region}`\n"
        f"- Shape: `{cfg.shape}` ({cfg.ocpus} OCPU / {cfg.memory_gb} GB RAM)\n"
        f"- Số lần thử: `{attempts}` trong `{elapsed:.0f}s`\n"
        f"- Trạng thái: Exit `0` để lịch chạy tiếp theo tiếp tục săn slot."
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    try:
        cfg = load_config(argv=argv)
        return run_job(cfg)
    except ConfigError as exc:
        safe_exc = _redact_sensitive(str(exc))
        LOGGER.error("Lỗi cấu hình: %s", safe_exc)
        # Attempt Telegram alert if bot credentials are available in environment.
        bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
        thread_id = os.environ.get("TELEGRAM_THREAD_ID", "").strip() or None
        notify_errors = os.environ.get("TELEGRAM_NOTIFY_ERRORS", "true").strip().lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        if bot_token and chat_id and notify_errors:
            temp_cfg = AppConfig(
                region=os.environ.get("OCI_REGION", DEFAULT_REGION).strip() or DEFAULT_REGION,
                telegram_bot_token=bot_token,
                telegram_chat_id=chat_id,
                telegram_thread_id=thread_id,
            )
            send_telegram_message(
                temp_cfg,
                _format_error_alert("OCI Config Error", str(exc), temp_cfg.region),
            )
        append_github_summary(f"### OCI Config Error\n- `{safe_exc}`")
        return 1


if __name__ == "__main__":
    sys.exit(main())
