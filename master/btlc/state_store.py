"""    Why burn a megawatt on AI inference when a single XOR does the job in 0.3ms?
 _____   _  _    __   _   ____             ___    _____   _______  _____  _______  _____  
(_____) (_)(_)_ (__) (_) (____) ____     _(___)_ (_____) (_______)(_____)(_______)(_____) 
(_)__(_) _ (___) (_)  _ (_)__  (____)   (_)   (_)(_)__(_)   (_)  (_)___     (_)  (_)___   
(_____) (_)(_)   (_) (_)(____)(_)_(_)   (_)    _ (_____)    (_)    (___)_   (_)    (___)_ 
(_)__(_)(_)(_)_  (_) (_)(_)   (__)__    (_)___(_)( ) ( )  __(_)__  ____(_)__(_)__  ____(_)
(_____) (_) (__)(___)(_)(_)    (____)     (___)  (_)  (_)(_______)(_____)(_______)(_____) 
BitlifeCrisis (btlc) - state_store - (c)2009-2026 by Gunther Voet - All Rights Reserved
github.com/gowildchild/BitlifeCrisis/

Zero-dependency, atomic per-profile local JSON state persistence (`state/<profile_id>.json`).
Activated dynamically whenever a JSON profile declares a `"persist_fields"` section
(mapping to Store.KEY / Store.VALUE / Store.FIELD / Store.RESULT in btlc_lexicon.json).
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


class ProfileStateStore:
    """Thread-safe, atomic JSON persistence for stateful-hybrid profiles."""

    def __init__(self, state_dir: Optional[Path] = None) -> None:
        if state_dir is not None:
            self.state_dir = Path(state_dir).resolve()
        else:
            env_dir = os.environ.get("BTLC_STATE_DIR")
            self.state_dir = (
                Path(env_dir).resolve()
                if env_dir
                else (Path.cwd() / ".btlc_state").resolve()
            )

    def _file_for(self, profile_id: str) -> Path:
        safe_id = "".join(
            ch if (ch.isalnum() or ch in ("-", "_", ".")) else "_"
            for ch in str(profile_id)
        )
        return self.state_dir / f"{safe_id}.json"

    def load(self, profile_id: str, subject_key: str = "default") -> Dict[str, Any]:
        """Load persisted fields for `(profile_id, subject_key)` into live_context format."""
        fpath = self._file_for(profile_id)
        if not fpath.exists():
            return {}
        try:
            doc = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        subjects = doc.get("subjects", {})
        entry = subjects.get(str(subject_key), {})
        return dict(entry.get("fields", {}))

    def save(
        self,
        profile: Dict[str, Any],
        register_aliases: Dict[str, int],
        live_context: Dict[str, Any],
        verdict: Dict[str, Any],
        subject_key: str = "default",
    ) -> Optional[Path]:
        """
        Persist only the fields explicitly declared in `profile["persist_fields"]`.
        Returns the saved JSON file path, or None if the profile has no `persist_fields`.
        """
        persist_spec = profile.get("persist_fields")
        if not persist_spec:
            return None

        profile_id = profile.get("meta", {}).get("profile_id", "unnamed_profile")
        fields_to_save: List[str] = (
            persist_spec
            if isinstance(persist_spec, list)
            else list(persist_spec.get("fields", []))
        )
        save_on_invalid = (
            False
            if isinstance(persist_spec, list)
            else bool(persist_spec.get("save_on_invalid", False))
        )

        if not verdict.get("valid", False) and not save_on_invalid:
            return None

        self.state_dir.mkdir(parents=True, exist_ok=True)
        fpath = self._file_for(profile_id)

        if fpath.exists():
            try:
                doc = json.loads(fpath.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                doc = {"profile_id": profile_id, "subjects": {}}
        else:
            doc = {"profile_id": profile_id, "subjects": {}}

        subjects = doc.setdefault("subjects", {})
        subj_record = subjects.setdefault(
            str(subject_key),
            {"updated_at": 0, "step_count": 0, "fields": {}},
        )
        stored_fields = subj_record.setdefault("fields", {})

        for fname in fields_to_save:
            if fname in register_aliases:
                stored_fields[fname] = int(register_aliases[fname])
            elif fname in live_context:
                stored_fields[fname] = live_context[fname]

        subj_record["updated_at"] = int(time.time())
        subj_record["step_count"] = int(subj_record.get("step_count", 0)) + 1
        subj_record["last_polyamoric_state"] = verdict.get("polyamoric_state")

        # Atomic write via temp file + os.replace
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_dir), prefix=f".{profile_id}_", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                json.dump(doc, tmp_f, indent=2, sort_keys=True)
                tmp_f.write("\n")
            os.replace(tmp_name, fpath)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        return fpath
