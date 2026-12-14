"""
rexdr - Control Assurance
catalog.py - Control library loader

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Loads frameworks, detection mappings, automated tests and
          attestations from the YAML catalog into one validated, indexed
          model. Generates a validation test (VAL-<code>) for every mapped
          detection. Refuses to start on a broken catalog - an unknown
          control id in a mapping would silently drop evidence, so it is
          an error, not a warning.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Is it working, and what is the proof?"

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# -- Third Party -------------------------------------------------------------
import yaml

# ============================================================================

logger = logging.getLogger(__name__)


@dataclass
class Control:
    uid: str                 # "ISO27001:A.8.8"
    framework: str           # "ISO27001"
    ref: str                 # "A.8.8"
    title: str
    group: str
    group_title: str


@dataclass
class Framework:
    id: str
    name: str
    version: str
    publisher: str
    licence: str
    default_enabled: bool
    soa: bool = False
    requires_licence: bool = False
    controls: list[Control] = field(default_factory=list)


@dataclass
class TestDef:
    id: str
    name: str
    kind: str                # automated | validation | attestation
    controls: list[str]
    check: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    every_minutes: int = 60
    detection_code: str | None = None
    owner_role: str | None = None
    every_days: int | None = None
    proof: str | None = None
    self_assessment: bool = False


@dataclass
class DetectionMap:
    code: str
    title: str
    engine: str
    technique: str
    tactic: str
    controls: list[str]


def _flatten(items: list) -> list[str]:
    out: list[str] = []
    for item in items or []:
        if isinstance(item, list):
            out.extend(_flatten(item))
        else:
            out.append(str(item))
    return sorted(set(out))


def _group_of(ref: str, groups: dict[str, str]) -> str:
    """Longest group key that prefixes the control ref ("A.8" for "A.8.15", "GV.OC" for "GV.OC-01")."""
    best = ""
    for key in groups:
        k = str(key)
        if (ref == k or ref.startswith(k + ".") or ref.startswith(k + "-") or ref.startswith(k)) and len(k) > len(best):
            best = k
    return best


class Catalog:
    """The whole control library, validated and indexed."""

    def __init__(self, catalog_dir: Path, cis_licensed: bool = False, licensed_dir: Path | None = None) -> None:
        self.dir = Path(catalog_dir)
        self.frameworks: dict[str, Framework] = {}
        self.controls: dict[str, Control] = {}
        self.detections: dict[str, DetectionMap] = {}
        self.tests: dict[str, TestDef] = {}
        self.tests_by_control: dict[str, list[str]] = defaultdict(list)
        self._load_frameworks(cis_licensed, licensed_dir)
        self._load_detections()
        self._load_tests()
        self._validate()

    # -------------------------------------------------------------------------
    # Loading
    # -------------------------------------------------------------------------

    def _load_frameworks(self, cis_licensed: bool, licensed_dir: Path | None) -> None:
        for path in sorted((self.dir / "frameworks").glob("*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            meta, groups = data["framework"], {str(k): v for k, v in (data.get("groups") or {}).items()}
            controls = data.get("controls") or []
            if meta.get("requires_licence"):
                licensed = Path(meta.get("licensed_content", ""))
                if licensed_dir:
                    licensed = licensed_dir / licensed.name
                if not cis_licensed or not licensed.exists():
                    logger.info("Framework %s is licence-gated and not enabled", meta["id"])
                    continue
                extra = yaml.safe_load(licensed.read_text(encoding="utf-8"))
                groups.update({str(k): v for k, v in (extra.get("groups") or {}).items()})
                controls = extra.get("controls") or []
            fw = Framework(
                id=meta["id"], name=meta["name"], version=str(meta["version"]), publisher=meta["publisher"],
                licence=meta.get("licence", ""), default_enabled=bool(meta.get("default_enabled")),
                soa=bool(meta.get("soa")), requires_licence=bool(meta.get("requires_licence")),
            )
            for ref, title in controls:
                ref = str(ref)
                group = _group_of(ref, groups)
                control = Control(uid=f"{fw.id}:{ref}", framework=fw.id, ref=ref, title=title,
                                  group=group, group_title=groups.get(group, ""))
                fw.controls.append(control)
                self.controls[control.uid] = control
            self.frameworks[fw.id] = fw

    def _load_detections(self) -> None:
        data = yaml.safe_load((self.dir / "mappings" / "detections.yaml").read_text(encoding="utf-8"))
        for code, d in data["detections"].items():
            self.detections[code] = DetectionMap(
                code=code, title=d["title"], engine=d["engine"], technique=d["technique"],
                tactic=d.get("tactic", ""), controls=_flatten(d["controls"]),
            )

    def _load_tests(self) -> None:
        auto = yaml.safe_load((self.dir / "tests" / "automated.yaml").read_text(encoding="utf-8"))
        for t in auto["tests"]:
            self._add_test(TestDef(
                id=t["id"], name=t["name"], kind="automated", controls=_flatten(t["controls"]),
                check=t["check"], params=t.get("params") or {}, every_minutes=int(t.get("every_minutes", 60)),
                self_assessment=bool(t.get("self_assessment")),
            ))
        for code, d in self.detections.items():
            self._add_test(TestDef(
                id=f"VAL-{code}", name=f"{d.title} detection fires when emulated", kind="validation",
                controls=d.controls, check="detection_validation", params={"detection_code": code},
                every_minutes=60, detection_code=code,
            ))
        att = yaml.safe_load((self.dir / "tests" / "attestations.yaml").read_text(encoding="utf-8"))
        for a in att["attestations"]:
            self._add_test(TestDef(
                id=a["id"], name=a["name"], kind="attestation", controls=_flatten(a["controls"]),
                owner_role=a["owner_role"], every_days=int(a["every_days"]), proof=a["proof"],
            ))

    def _add_test(self, test: TestDef) -> None:
        if test.id in self.tests:
            raise ValueError(f"Duplicate test id {test.id}")
        self.tests[test.id] = test
        for uid in test.controls:
            self.tests_by_control[uid].append(test.id)

    def _validate(self) -> None:
        known_frameworks = set(self.frameworks)
        problems = []
        for test in self.tests.values():
            for uid in test.controls:
                fw = uid.split(":", 1)[0]
                if fw in known_frameworks and uid not in self.controls:
                    problems.append(f"{test.id} references unknown control {uid}")
        for d in self.detections.values():
            if not d.controls:
                problems.append(f"Detection {d.code} maps to no controls")
        if problems:
            raise ValueError("Control catalog is inconsistent:\n  " + "\n  ".join(problems))
        logger.info("Catalog loaded - frameworks=%d controls=%d tests=%d detections=%d",
                    len(self.frameworks), len(self.controls), len(self.tests), len(self.detections))

    # -------------------------------------------------------------------------
    # Lookups
    # -------------------------------------------------------------------------

    def controls_for(self, framework_id: str) -> list[Control]:
        fw = self.frameworks.get(framework_id)
        return fw.controls if fw else []

    def tests_for(self, control_uid: str) -> list[TestDef]:
        return [self.tests[t] for t in self.tests_by_control.get(control_uid, [])]

    def detections_for(self, control_uid: str) -> list[DetectionMap]:
        return [d for d in self.detections.values() if control_uid in d.controls]
