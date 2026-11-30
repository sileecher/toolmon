import json

import pytest

from toolwatch.demo_data import read_replay, validate_events


@pytest.mark.parametrize(
    "event",
    [
        {"cpu": "very busy"},
        {"cpu": float("nan")},
        {"rss": -1},
        {"source": {"bad": 1}},
        {"text": ["not text"]},
        {"job": ""},
        {"shell": "do not execute"},
        {"text": "x" * 65537},
    ],
)
def test_replay_rejects_invalid_data(event):
    with pytest.raises(ValueError):
        validate_events([event])


def test_replay_rejects_unbounded_job_count():
    with pytest.raises(ValueError, match="64 jobs"):
        validate_events([{"job": str(i)} for i in range(65)])


def test_replay_file_validated_before_ui(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps({"rss": "not a number"}) + "\n")
    with pytest.raises(ValueError):
        read_replay(path)
