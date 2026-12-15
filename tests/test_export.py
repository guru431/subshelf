from dataclasses import replace

import pytest

from subs.config import from_env
from subs.export import INDEX, export_groups, export_path

URL = "https://subscriptions.example.org"


def test_export_writes_qr_and_text_per_group_and_index(tmp_path):
    out = tmp_path / "export"
    export_groups(out, [("family", "Семья", "T" * 32), ("my", "_My", "M" * 32)], URL)
    assert (out / "family.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    text = (out / "family.txt").read_text(encoding="utf-8")
    assert "Семья" in text and f"{URL}/{'T' * 32}" in text
    index = (out / INDEX).read_text(encoding="utf-8")
    assert "family" in index and "_My" in index and f"{URL}/{'M' * 32}" in index


def test_export_removes_groups_that_are_gone(tmp_path):
    out = tmp_path / "export"
    export_groups(out, [("family", "Семья", "T" * 32), ("old", "Старая", "O" * 32)], URL)
    (out / "notes.txt").write_text("unrelated", encoding="utf-8")
    export_groups(out, [("family", "Семья", "T" * 32)], URL)
    assert sorted(p.name for p in out.iterdir()) == ["family.png", "family.txt", INDEX, "notes.txt"]


def test_interrupted_export_recovers_known_versions_only(tmp_path):
    import json
    from hashlib import sha256

    from subs.export import qr_png
    from subs.file_batch import EXPORT_PREFIX, MANIFEST

    export_groups(tmp_path, [("family", "Family", "A"*32)], URL)
    png = tmp_path / "family.png"
    old, new = png.read_bytes(), qr_png(f"{URL}/{'B'*32}")
    stage = tmp_path / (EXPORT_PREFIX + "interrupted")
    (stage / "previous").mkdir(parents=True)
    (stage / "incoming").mkdir()
    (stage / "previous" / png.name).write_bytes(old)
    (stage / MANIFEST).write_text(json.dumps({png.name: [sha256(data).hexdigest() for data in (old, new)]}))
    png.write_bytes(b"manual")
    with pytest.raises(ValueError, match="Конфликт"):
        export_groups(tmp_path, [], URL)
    assert png.read_bytes() == b"manual" and stage.exists()
    png.write_bytes(new)
    export_groups(tmp_path, [("family", "Family", "A"*32)], URL)
    assert png.read_bytes() == old and not stage.exists()


def test_legacy_index_is_replaced_with_personal_file(tmp_path):
    out = tmp_path / "export"
    out.mkdir()
    (out / "index.txt").write_text(
        f"index\tPrivate\t{URL}/{'A' * 32}\nother\tOther\t{URL}/{'B' * 32}\n", encoding="utf-8")
    export_groups(out, [("index", "Private", "A" * 32), ("other", "Other", "B" * 32)], URL)
    assert (out / "index.txt").read_text(encoding="utf-8").splitlines() == ["Private", f"{URL}/{'A' * 32}"]
    assert "other" in (out / INDEX).read_text(encoding="utf-8")


@pytest.mark.parametrize("extension", ["txt", "png"])
@pytest.mark.parametrize("retain", [False, True])
def test_export_preserves_modified_files_and_rolls_back_whole_batch(tmp_path, extension, retain):
    family = ("family", "Family", "A" * 32)
    export_groups(tmp_path, [family], URL)
    (tmp_path / f"family.{extension}").write_bytes(b"edited")
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    with pytest.raises(ValueError, match=rf"family\.{extension}"):
        export_groups(tmp_path, ([family] if retain else []) + [("new", "New", "B" * 32)], URL)
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_export_removes_owned_qr_even_without_owned_text(tmp_path):
    group = ("family", "Family", "A" * 32)
    export_groups(tmp_path, [group], URL)
    (tmp_path / "family.txt").unlink()
    export_groups(tmp_path, [], URL)
    assert not (tmp_path / "family.png").exists()
    export_groups(tmp_path, [("family", "Updated", "B" * 32)], URL)
    assert "Updated" in (tmp_path / "family.txt").read_text(encoding="utf-8")


def test_rejects_working_directory_and_data_tree(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = from_env({"SUBS_HOME": str(tmp_path)})
    assert export_path(cfg) == tmp_path / "data" / "export"
    for path in (tmp_path, cfg.db.parent, cfg.db, cfg.pub_dir / "export"):
        with pytest.raises(ValueError, match="пересекается"):
            export_path(replace(cfg, export_dir=path))
