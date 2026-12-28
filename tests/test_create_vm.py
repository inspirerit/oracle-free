from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import create_vm  # noqa: E402


SAMPLE_PEM = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\n"
    "-----END PRIVATE KEY-----\n"
)
SAMPLE_SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTests user@example.com"


class FakeServiceError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class FakeResponse:
    def __init__(self, data: object) -> None:
        self.data = data


class FakeModel:
    def __init__(self, **kwargs: object) -> None:
        for key, value in kwargs.items():
            setattr(self, key, value)


def make_fake_oci_module() -> types.SimpleNamespace:
    def list_call_get_all_results(fn, **kwargs):
        return fn(**kwargs)

    def validate_config(cfg: dict) -> None:
        required = ("user", "tenancy", "fingerprint", "region")
        for field in required:
            if not cfg.get(field):
                raise ValueError(f"missing {field}")
        if not cfg.get("key_content") and not cfg.get("key_file"):
            raise ValueError("missing key_content or key_file")

    return types.SimpleNamespace(
        exceptions=types.SimpleNamespace(ServiceError=FakeServiceError),
        pagination=types.SimpleNamespace(list_call_get_all_results=list_call_get_all_results),
        config=types.SimpleNamespace(validate_config=validate_config, from_file=lambda: {}),
        core=types.SimpleNamespace(
            models=types.SimpleNamespace(
                InstanceSourceViaImageDetails=FakeModel,
                CreateVnicDetails=FakeModel,
                LaunchInstanceShapeConfigDetails=FakeModel,
                LaunchInstanceDetails=FakeModel,
            )
        ),
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeIdentityClient:
    def __init__(self, ads: list[str]) -> None:
        self.ads = ads

    def list_availability_domains(self, tenancy_id: str) -> FakeResponse:
        return FakeResponse([types.SimpleNamespace(name=ad) for ad in self.ads])


class FakeComputeClient:
    def __init__(
        self,
        images=None,
        instances=None,
        launch_outcomes=None,
        vnic_attachments=None,
    ) -> None:
        self.images = images if images is not None else []
        self.instances = instances if instances is not None else []
        self.launch_outcomes = list(launch_outcomes) if launch_outcomes is not None else []
        self.vnic_attachments = vnic_attachments if vnic_attachments is not None else []
        self.launch_calls: list[object] = []

    def list_images(self, **kwargs) -> FakeResponse:
        return FakeResponse(self.images)

    def get_image(self, image_id: str) -> FakeResponse:
        for img in self.images:
            if img.id == image_id:
                return FakeResponse(img)
        raise FakeServiceError(404, "NotAuthorizedOrNotFound", "image not found")

    def list_instances(self, **kwargs) -> FakeResponse:
        return FakeResponse(self.instances)

    def launch_instance(self, details: object) -> FakeResponse:
        self.launch_calls.append(details)
        if not self.launch_outcomes:
            raise AssertionError("Unexpected launch_instance call")
        outcome = self.launch_outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return FakeResponse(outcome)

    def list_vnic_attachments(self, **kwargs) -> FakeResponse:
        return FakeResponse(self.vnic_attachments)


class FakeNetworkClient:
    def __init__(self, subnets=None, vnics=None) -> None:
        self.subnets = subnets if subnets is not None else []
        self.vnics = vnics if vnics is not None else {}

    def list_subnets(self, **kwargs) -> FakeResponse:
        return FakeResponse(self.subnets)

    def get_subnet(self, subnet_id: str) -> FakeResponse:
        for subnet in self.subnets:
            if subnet.id == subnet_id:
                return FakeResponse(subnet)
        raise FakeServiceError(404, "NotAuthorizedOrNotFound", "subnet not found")

    def get_vnic(self, vnic_id: str) -> FakeResponse:
        return FakeResponse(self.vnics[vnic_id])


def make_default_images():
    return [
        types.SimpleNamespace(
            id="img-gpu",
            operating_system="Canonical Ubuntu",
            operating_system_version="24.04",
            display_name="Canonical-Ubuntu-24.04-GPU-aarch64-2026.11.01-0",
        ),
        types.SimpleNamespace(
            id="img-minimal-new",
            operating_system="Canonical Ubuntu",
            operating_system_version="24.04 Minimal",
            display_name="Canonical-Ubuntu-24.04-Minimal-aarch64-2026.12.01-0",
        ),
        types.SimpleNamespace(
            id="img-std-new",
            operating_system="Canonical Ubuntu",
            operating_system_version="24.04",
            display_name="Canonical-Ubuntu-24.04-aarch64-2026.11.20-0",
        ),
        types.SimpleNamespace(
            id="img-std-old",
            operating_system="Canonical Ubuntu",
            operating_system_version="24.04",
            display_name="Canonical-Ubuntu-24.04-aarch64-2026.08.01-0",
        ),
    ]


def make_default_subnets():
    return [
        types.SimpleNamespace(
            id="subnet-priv",
            display_name="private-subnet",
            lifecycle_state="AVAILABLE",
            prohibit_public_ip_on_vnic=True,
            availability_domain=None,
        ),
        types.SimpleNamespace(
            id="subnet-ad1",
            display_name="public-ad1",
            lifecycle_state="AVAILABLE",
            prohibit_public_ip_on_vnic=False,
            availability_domain="XYZ:AP-SINGAPORE-1-AD-1",
        ),
        types.SimpleNamespace(
            id="subnet-pub-reg",
            display_name="public-regional",
            lifecycle_state="AVAILABLE",
            prohibit_public_ip_on_vnic=False,
            availability_domain=None,
        ),
    ]


def make_base_env(**overrides: str) -> dict[str, str]:
    env = {
        "OCI_USER_OCID": "ocid1.user.oc1..test",
        "OCI_TENANCY_OCID": "ocid1.tenancy.oc1..test",
        "OCI_FINGERPRINT": "aa:bb:cc:dd",
        "OCI_PRIVATE_KEY": SAMPLE_PEM,
        "OCI_SSH_PUBLIC_KEY": SAMPLE_SSH_KEY,
        "TELEGRAM_BOT_TOKEN": "123:abc",
        "TELEGRAM_CHAT_ID": "999999",
    }
    env.update(overrides)
    return env


class TestPrivateKeyNormalization(unittest.TestCase):
    def test_multiline_pem(self) -> None:
        self.assertEqual(create_vm.normalize_private_key(SAMPLE_PEM), SAMPLE_PEM)

    def test_crlf_and_literal_newlines(self) -> None:
        crlf = SAMPLE_PEM.replace("\n", "\r\n")
        self.assertEqual(create_vm.normalize_private_key(crlf), SAMPLE_PEM)

        escaped = SAMPLE_PEM.strip().replace("\n", "\\n")
        self.assertEqual(create_vm.normalize_private_key(escaped), SAMPLE_PEM)

    def test_base64_encoded_pem(self) -> None:
        b64 = base64.b64encode(SAMPLE_PEM.encode("utf-8")).decode("ascii")
        self.assertEqual(create_vm.normalize_private_key(b64), SAMPLE_PEM)

    def test_invalid_key_raises(self) -> None:
        with self.assertRaises(create_vm.ConfigError):
            create_vm.normalize_private_key("not-a-valid-key!!!")


class TestLoadConfig(unittest.TestCase):
    def test_defaults(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=[])
        self.assertEqual(cfg.region, "ap-singapore-1")
        self.assertEqual(cfg.shape, "VM.Standard.A1.Flex")
        self.assertEqual(cfg.ocpus, 2)
        self.assertEqual(cfg.memory_gb, 12)
        self.assertEqual(cfg.boot_volume_gb, 50)
        self.assertEqual(cfg.os_version, "24.04")
        self.assertFalse(cfg.dry_run)

    def test_free_tier_limits_enforced(self) -> None:
        for overrides in [
            {"OCI_OCPUS": "5"},
            {"OCI_MEMORY_GB": "25"},
            {"OCI_BOOT_VOLUME_GB": "40"},
            {"OCI_BOOT_VOLUME_GB": "250"},
            {"OCI_OCPUS": "1", "OCI_MEMORY_GB": "0"},
            {"OCI_SSH_PUBLIC_KEY": "invalid-ssh-key"},
            {"OCI_RETRY_INTERVAL_SECONDS": "10"},
            {"TELEGRAM_HEARTBEAT_INTERVAL_HOURS": "-1"},
            {"TELEGRAM_HEARTBEAT_INTERVAL_HOURS": "25"},
        ]:
            with self.subTest(overrides=overrides):
                with self.assertRaises(create_vm.ConfigError):
                    create_vm.load_config(environ=make_base_env(**overrides), argv=[])

    def test_bad_memory_to_ocpu_ratio(self) -> None:
        with self.assertRaises(create_vm.ConfigError):
            create_vm.load_config(environ=make_base_env(OCI_OCPUS="4", OCI_MEMORY_GB="2"), argv=[])

    def test_build_sdk_config_omits_key_file_when_using_key_content(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=[])
        sdk_cfg = create_vm.build_oci_sdk_config(cfg, oci_module=make_fake_oci_module())
        self.assertIn("key_content", sdk_cfg)
        self.assertNotIn("key_file", sdk_cfg)

    def test_multiline_ssh_public_keys(self) -> None:
        second_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQTestRsaKey user@example.com"
        combined = f"\n{SAMPLE_SSH_KEY}\r\n\r\n{second_key}\n"
        cfg = create_vm.load_config(
            environ=make_base_env(OCI_SSH_PUBLIC_KEY=combined), argv=[]
        )
        self.assertEqual(cfg.ssh_public_key, f"{SAMPLE_SSH_KEY}\n{second_key}")

        with self.assertRaises(create_vm.ConfigError):
            create_vm.load_config(
                environ=make_base_env(OCI_SSH_PUBLIC_KEY=f"{SAMPLE_SSH_KEY}\nnot-a-valid-key"),
                argv=[],
            )


class TestDiscoveryAndQuota(unittest.TestCase):
    def setUp(self) -> None:
        self.oci = make_fake_oci_module()

    def test_discover_ubuntu_standard_image(self) -> None:
        compute = FakeComputeClient(images=make_default_images())
        img_id, img_name = create_vm.discover_ubuntu_image(
            compute, "comp", "VM.Standard.A1.Flex", "24.04", False, None, oci_module=self.oci
        )
        self.assertEqual(img_id, "img-std-new")
        self.assertNotIn("Minimal", img_name)

    def test_discover_ubuntu_minimal_image(self) -> None:
        compute = FakeComputeClient(images=make_default_images())
        img_id, img_name = create_vm.discover_ubuntu_image(
            compute, "comp", "VM.Standard.A1.Flex", "24.04", True, None, oci_module=self.oci
        )
        self.assertEqual(img_id, "img-minimal-new")
        self.assertIn("Minimal", img_name)

    def test_discover_ubuntu_image_not_found(self) -> None:
        compute = FakeComputeClient(images=[])
        with self.assertRaises(create_vm.ConfigError):
            create_vm.discover_ubuntu_image(
                compute, "comp", "VM.Standard.A1.Flex", "24.04", False, None, oci_module=self.oci
            )

    def test_discover_subnet_prefers_regional_public(self) -> None:
        network = FakeNetworkClient(subnets=make_default_subnets())
        sub_id, sub_name, sub_ad = create_vm.discover_subnet(
            network, "comp", True, ["XYZ:AP-SINGAPORE-1-AD-1"], None, oci_module=self.oci
        )
        self.assertEqual(sub_id, "subnet-pub-reg")
        self.assertEqual(sub_name, "public-regional")
        self.assertIsNone(sub_ad)

    def test_discover_subnet_rejects_private_override(self) -> None:
        network = FakeNetworkClient(subnets=make_default_subnets())
        with self.assertRaises(create_vm.ConfigError):
            create_vm.discover_subnet(
                network, "comp", True, ["XYZ:AP-SINGAPORE-1-AD-1"], "subnet-priv", oci_module=self.oci
            )

    def test_discover_subnet_empty_mentions_vcn_wizard(self) -> None:
        network = FakeNetworkClient(subnets=[])
        with self.assertRaises(create_vm.ConfigError) as ctx:
            create_vm.discover_subnet(
                network, "comp", True, ["XYZ:AP-SINGAPORE-1-AD-1"], None, oci_module=self.oci
            )
        self.assertIn("Start VCN Wizard", str(ctx.exception))

    def test_check_existing_instances_ignores_terminated(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=[])
        instances = [
            types.SimpleNamespace(
                id="old-1",
                display_name=cfg.display_name,
                lifecycle_state="TERMINATED",
                shape="VM.Standard.A1.Flex",
                shape_config=types.SimpleNamespace(ocpus=4, memory_in_gbs=24),
            )
        ]
        compute = FakeComputeClient(instances=instances)
        status, info = create_vm.check_existing_instances(compute, "comp", cfg, oci_module=self.oci)
        self.assertEqual(status, "ok")
        self.assertEqual(info["used_ocpus"], 0.0)

    def test_check_existing_instances_already_exists(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=[])
        instances = [
            types.SimpleNamespace(
                id="inst-1",
                display_name=cfg.display_name,
                lifecycle_state="RUNNING",
                shape="VM.Standard.A1.Flex",
                shape_config=types.SimpleNamespace(ocpus=2, memory_in_gbs=12),
            )
        ]
        compute = FakeComputeClient(instances=instances)
        status, info = create_vm.check_existing_instances(compute, "comp", cfg, oci_module=self.oci)
        self.assertEqual(status, "already_exists")
        self.assertEqual(info["instance_id"], "inst-1")

    def test_check_existing_instances_quota_exceeded(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(OCI_OCPUS="2", OCI_MEMORY_GB="12"), argv=[])
        instances = [
            types.SimpleNamespace(
                id="other-1",
                display_name="existing-arm",
                lifecycle_state="RUNNING",
                shape="VM.Standard.A1.Flex",
                shape_config=types.SimpleNamespace(ocpus=3, memory_in_gbs=18),
            )
        ]
        compute = FakeComputeClient(instances=instances)
        status, _ = create_vm.check_existing_instances(compute, "comp", cfg, oci_module=self.oci)
        self.assertEqual(status, "quota_exceeded")


class TestRunJob(unittest.TestCase):
    def setUp(self) -> None:
        self.oci = make_fake_oci_module()
        self.identity = FakeIdentityClient(["XYZ:AP-SINGAPORE-1-AD-1"])
        self.network = FakeNetworkClient(
            subnets=make_default_subnets(),
            vnics={
                "vnic-1": types.SimpleNamespace(public_ip="152.67.1.2", private_ip="10.0.0.10")
            },
        )

    def _run_with_outputs(self, cfg, compute, clock, now_utc=None):
        notifications: list[str] = []
        utc_dt = now_utc or datetime(2026, 12, 28, 16, 10, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            gh_output = Path(tmp) / "gh_output.txt"
            gh_summary = Path(tmp) / "gh_summary.md"
            with patch.dict(
                os.environ,
                {"GITHUB_OUTPUT": str(gh_output), "GITHUB_STEP_SUMMARY": str(gh_summary)},
                clear=False,
            ):
                rc = create_vm.run_job(
                    cfg,
                    clients={"identity": self.identity, "compute": compute, "network": self.network},
                    oci_module=self.oci,
                    sleep_fn=clock.sleep,
                    monotonic_fn=clock.monotonic,
                    notify_fn=lambda _cfg, msg: notifications.append(msg) or True,
                    now_utc_fn=lambda: utc_dt,
                )
            output_text = gh_output.read_text(encoding="utf-8") if gh_output.exists() else ""
            summary_text = gh_summary.read_text(encoding="utf-8") if gh_summary.exists() else ""
            return rc, notifications, output_text, summary_text

    def test_dry_run_sends_test_notification_and_skips_launch(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=["--dry-run"])
        compute = FakeComputeClient(images=make_default_images(), instances=[])
        clock = FakeClock()

        rc, notifications, output_text, summary_text = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 0)
        self.assertEqual(len(compute.launch_calls), 0)
        self.assertEqual(len(notifications), 1)
        self.assertIn("[DRY RUN]", notifications[0])
        self.assertEqual(output_text, "")
        self.assertNotIn("subnet-pub-reg", summary_text)
        self.assertNotIn("public-regional", summary_text)
        self.assertNotIn("img-std-new", summary_text)
        self.assertNotIn("XYZ:", summary_text)

    def test_capacity_exhausted_exits_zero_without_spamming_telegram(self) -> None:
        cfg = create_vm.load_config(
            environ=make_base_env(OCI_RETRY_INTERVAL_SECONDS="20", OCI_MAX_RUNTIME_SECONDS="25"),
            argv=[],
        )
        compute = FakeComputeClient(
            images=make_default_images(),
            launch_outcomes=[
                FakeServiceError(500, "InternalError", "Out of host capacity."),
                FakeServiceError(500, "InternalError", "Out of host capacity."),
            ],
        )
        clock = FakeClock()

        rc, notifications, output_text, _ = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 0)
        self.assertEqual(len(compute.launch_calls), 2)
        self.assertEqual(clock.sleeps, [20.0])
        self.assertEqual(len(notifications), 0)
        self.assertIn("instance_created=false", output_text)

    def test_rate_limit_backoff(self) -> None:
        cfg = create_vm.load_config(
            environ=make_base_env(OCI_RETRY_INTERVAL_SECONDS="20", OCI_MAX_RUNTIME_SECONDS="150"),
            argv=[],
        )
        compute = FakeComputeClient(
            images=make_default_images(),
            launch_outcomes=[
                FakeServiceError(429, "TooManyRequests", "Too many requests."),
                FakeServiceError(429, "TooManyRequests", "Too many requests."),
                FakeServiceError(429, "TooManyRequests", "Too many requests."),
            ],
        )
        clock = FakeClock()

        rc, _, _, _ = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 0)
        self.assertEqual(len(compute.launch_calls), 3)
        # First 429 backs off 40s, second backs off 80s; third would need 160s > remaining 30s so loop exits immediately.
        self.assertEqual(clock.sleeps, [40.0, 80.0])

    def test_fatal_error_exits_one_and_notifies(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(), argv=[])
        compute = FakeComputeClient(
            images=make_default_images(),
            launch_outcomes=[
                FakeServiceError(401, "NotAuthenticated", "Authentication failed."),
            ],
        )
        clock = FakeClock()

        rc, notifications, _, _ = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 1)
        self.assertEqual(len(notifications), 1)
        self.assertIn("Fatal", notifications[0])

    def test_success_on_second_attempt_after_capacity(self) -> None:
        cfg = create_vm.load_config(
            environ=make_base_env(OCI_RETRY_INTERVAL_SECONDS="20", OCI_MAX_RUNTIME_SECONDS="120"),
            argv=[],
        )
        compute = FakeComputeClient(
            images=make_default_images(),
            launch_outcomes=[
                FakeServiceError(500, "InternalError", "Out of host capacity."),
                types.SimpleNamespace(id="ocid1.instance.oc1..ok", lifecycle_state="PROVISIONING"),
            ],
            vnic_attachments=[types.SimpleNamespace(vnic_id="vnic-1")],
        )
        clock = FakeClock()

        rc, notifications, output_text, summary_text = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 0)
        self.assertEqual(len(compute.launch_calls), 2)
        self.assertEqual(len(notifications), 1)
        self.assertIn("ssh ubuntu@152.67.1.2", notifications[0])
        self.assertIn("ocid1.instance.oc1..ok", notifications[0])
        self.assertIn("instance_created=true", output_text)
        for sensitive in ("152.67.1.2", "10.0.0.10", "ocid1.instance.oc1..ok", "subnet-public"):
            with self.subTest(sensitive=sensitive):
                self.assertNotIn(sensitive, output_text)
                self.assertNotIn(sensitive, summary_text)

    def test_quota_exceeded_stops_and_notifies(self) -> None:
        cfg = create_vm.load_config(environ=make_base_env(OCI_OCPUS="2", OCI_MEMORY_GB="12"), argv=[])
        compute = FakeComputeClient(
            images=make_default_images(),
            instances=[
                types.SimpleNamespace(
                    id="existing-arm",
                    display_name="other-vm",
                    lifecycle_state="RUNNING",
                    shape="VM.Standard.A1.Flex",
                    shape_config=types.SimpleNamespace(ocpus=4, memory_in_gbs=24),
                )
            ],
        )
        clock = FakeClock()

        rc, notifications, output_text, _ = self._run_with_outputs(cfg, compute, clock)
        self.assertEqual(rc, 0)
        self.assertEqual(len(compute.launch_calls), 0)
        self.assertEqual(len(notifications), 1)
        self.assertIn("quota", notifications[0].lower())
        self.assertIn("quota_blocked=true", output_text)

    def test_heartbeat_sent_only_in_scheduled_window(self) -> None:
        cfg = create_vm.load_config(
            environ=make_base_env(
                OCI_MAX_RUNTIME_SECONDS="0",
                TELEGRAM_HEARTBEAT_INTERVAL_HOURS="2",
            ),
            argv=[],
        )
        for ts, should_notify in [
            (datetime(2026, 12, 28, 16, 1, tzinfo=timezone.utc), True),
            (datetime(2026, 12, 28, 16, 6, tzinfo=timezone.utc), False),
            (datetime(2026, 12, 28, 17, 1, tzinfo=timezone.utc), False),
        ]:
            with self.subTest(ts=ts.isoformat()):
                compute = FakeComputeClient(
                    images=make_default_images(),
                    launch_outcomes=[
                        FakeServiceError(500, "InternalError", "Out of host capacity.")
                    ],
                )
                rc, notifications, _, _ = self._run_with_outputs(
                    cfg, compute, FakeClock(), now_utc=ts
                )
                self.assertEqual(rc, 0)
                if should_notify:
                    self.assertEqual(len(notifications), 1)
                    self.assertIn("[Heartbeat]", notifications[0])
                else:
                    self.assertEqual(len(notifications), 0)


class TestHeartbeatHelper(unittest.TestCase):
    def test_should_send_heartbeat(self) -> None:
        self.assertFalse(
            create_vm.should_send_heartbeat(0, datetime(2026, 12, 28, 16, 0, tzinfo=timezone.utc))
        )
        self.assertTrue(
            create_vm.should_send_heartbeat(1, datetime(2026, 12, 28, 17, 3, tzinfo=timezone.utc))
        )
        self.assertFalse(
            create_vm.should_send_heartbeat(1, datetime(2026, 12, 28, 17, 5, tzinfo=timezone.utc))
        )
        self.assertTrue(
            create_vm.should_send_heartbeat(2, datetime(2026, 12, 28, 16, 4, tzinfo=timezone.utc))
        )
        self.assertFalse(
            create_vm.should_send_heartbeat(2, datetime(2026, 12, 28, 15, 2, tzinfo=timezone.utc))
        )


class TestRedactionHelpers(unittest.TestCase):
    def test_redact_sensitive_and_public_ad_label(self) -> None:
        sample = "Failed on ocid1.subnet.oc1..examplefake123 for host 152.67.1.2 (10.0.0.5)"
        redacted = create_vm._redact_sensitive(sample)
        self.assertNotIn("ocid1.", redacted)
        self.assertNotIn("152.67.1.2", redacted)
        self.assertNotIn("10.0.0.5", redacted)
        self.assertIn("[REDACTED_OCID]", redacted)
        self.assertIn("[REDACTED_IP]", redacted)
        self.assertEqual(create_vm._public_ad_label("AbCd:AP-SINGAPORE-1-AD-1"), "AP-SINGAPORE-1-AD-1")
        self.assertEqual(create_vm._public_ad_label("AP-SINGAPORE-1-AD-1"), "AP-SINGAPORE-1-AD-1")


class TestTelegramSupport(unittest.TestCase):
    def test_parse_telegram_target_variants(self) -> None:
        self.assertEqual(create_vm.parse_telegram_target("1234567890/42"), ("-1001234567890", 42))
        self.assertEqual(
            create_vm.parse_telegram_target("-1001234567890/42"), ("-1001234567890", 42)
        )
        self.assertEqual(
            create_vm.parse_telegram_target("https://t.me/c/1234567890/42"),
            ("-1001234567890", 42),
        )
        self.assertEqual(create_vm.parse_telegram_target("123456789"), ("123456789", None))
        self.assertEqual(
            create_vm.parse_telegram_target("-1001234567890", "42"),
            ("-1001234567890", 42),
        )

    def test_parse_telegram_target_invalid(self) -> None:
        for raw, thread in [
            ("1234567890/abc", None),
            ("1234567890/0", None),
            ("1/2/3", None),
            ("-1001234567890", "notanint"),
            ("-1001234567890/100", "200"),
        ]:
            with self.subTest(raw=raw, thread=thread):
                with self.assertRaises(create_vm.ConfigError):
                    create_vm.parse_telegram_target(raw, thread)

    def test_send_telegram_message_includes_thread_id(self) -> None:
        cfg = create_vm.AppConfig(
            telegram_bot_token="123:fake",
            telegram_chat_id="1234567890/42",
        )
        captured: dict[str, object] = {}

        class FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=15):
            captured["payload"] = json.loads(req.data.decode("utf-8"))
            captured["timeout"] = timeout
            return FakeResp()

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ok = create_vm.send_telegram_message(cfg, "<b>Hello</b>")

        self.assertTrue(ok)
        self.assertEqual(captured["payload"]["chat_id"], "-1001234567890")
        self.assertEqual(captured["payload"]["message_thread_id"], 42)
        self.assertEqual(captured["payload"]["parse_mode"], "HTML")


class TestWorkflowFile(unittest.TestCase):
    def test_workflow_contains_required_directives(self) -> None:
        wf_path = ROOT_DIR / ".github" / "workflows" / "oci-create-vm.yml"
        self.assertTrue(wf_path.is_file(), f"Missing workflow file: {wf_path}")
        content = wf_path.read_text(encoding="utf-8")

        for expected in (
            "schedule:",
            'cron: "3,8,13,18,23,28,33,38,43,48,53,58 * * * *"',
            "workflow_dispatch:",
            "concurrency:",
            "actions: write",
            "actions/cache@v5",
            "path: .venv",
            ".venv/bin/python scripts/create_vm.py",
            "gh workflow disable oci-create-vm.yml",
            "OCI_USER_OCID",
            "OCI_TENANCY_OCID",
            "OCI_FINGERPRINT",
            "OCI_PRIVATE_KEY",
            "OCI_SSH_PUBLIC_KEY",
            "TELEGRAM_BOT_TOKEN",
            "TELEGRAM_CHAT_ID",
            "TELEGRAM_HEARTBEAT_INTERVAL_HOURS",
            "OCI_OCPUS",
            "OCI_MEMORY_GB",
            "OCI_BOOT_VOLUME_GB",
            "OCI_DRY_RUN",
            "inputs.dry_run != true",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, content)


if __name__ == "__main__":
    unittest.main()
