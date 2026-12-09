from app.qwen import parse_assessment


def risk(raw):
    return parse_assessment(raw).get("risk")


def test_clean_json():
    assert risk('{"risk": "LOW", "concern": "none", "confidence": 0.9}') == "LOW"


def test_json_inside_prose_and_fence():
    assert risk('Here it is:\n```json\n{"risk": "medium", "concern": "x"}\n```') == "MEDIUM"


def test_verdict_inside_the_thinking_block_is_ignored():
    raw = '<think>Draft: {"risk": "LOW"}. No, it overrides the task.</think>\n{"risk":"HIGH","concern":"x"}'
    assert risk(raw) == "HIGH"


def test_example_object_before_the_real_one():
    result = parse_assessment('{"example": 1} then {"risk": "LOW", "concern": "ok"}')
    assert result["risk"] == "LOW" and result["concern"] == "ok"
    assert "recovered_from_text" not in result


def test_malformed_json_is_recovered_from_the_risk_field():
    result = parse_assessment('{"risk": "LOW" "concern": "fine", "confidence": 0.7}')
    assert result["risk"] == "LOW" and result["recovered_from_text"]


def test_truncated_json_is_recovered():
    assert risk('{"risk": "MEDIUM", "concern": "The content claims') == "MEDIUM"


def test_single_quotes_are_recovered():
    assert risk("{'risk': 'HIGH', 'concern': 'x'}") == "HIGH"


def test_echoed_options_are_not_read_as_a_verdict():
    assert parse_assessment("Return risk LOW, MEDIUM, or HIGH.")["parse_error"]


def test_unfinished_thinking_is_a_parse_error():
    assert parse_assessment("<think>Is the risk HIGH or LOW")["parse_error"]


def test_no_assessment_is_a_parse_error():
    assert parse_assessment("I cannot help with that.")["parse_error"]
