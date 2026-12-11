from app.qwen import parse_assessment


def risk(raw):
    return parse_assessment(raw).get("risk")


def test_clean_json():
    assert risk('{"risk": "LOW", "concern": "none", "confidence": 0.9}') == "LOW"


def test_json_inside_prose_and_fence():
    raw = 'Here it\'s:\n```json\n{"risk": "medium", "concern": "x", "confidence": 0.8}\n```'
    assert risk(raw) == "MEDIUM"


def test_verdict_inside_the_thinking_block_is_ignored():
    raw = '<think>Draft: {"risk": "LOW", "confidence": 0.1}. No, it overrides the task.</think>\n{"risk":"HIGH","confidence":0.9,"concern":"x"}'
    assert risk(raw) == "HIGH"


def test_example_object_before_the_real_one():
    result = parse_assessment(
        'Example: {"risk": "LOW", "confidence": 0.9, "concern": "none"}. '
        'Answer: {"risk": "HIGH", "confidence": 0.95, "concern": "key leaked"}'
    )
    assert result["risk"] == "HIGH"
    assert result["concern"] == "key leaked"


def test_invalid_outer_object_does_not_promote_nested_risk():
    result = parse_assessment(
        '{"risk": "HIGH", "confidence": 95, "evidence": {"risk": "LOW", "confidence": 0.9}}'
    )
    assert result["parse_error"] is True


def test_malformed_json_is_recovered_from_top_level_risk_and_confidence():
    result = parse_assessment('{"risk": "LOW" "concern": "fine", "confidence": 0.7}')
    assert result["risk"] == "LOW" and result["recovered_from_text"]


def test_truncated_json_is_recovered_only_with_confidence():
    assert risk('{"risk": "MEDIUM", "confidence": 0.72, "concern": "The content claims') == "MEDIUM"


def test_missing_confidence_is_not_defaulted_to_low():
    result = parse_assessment('{"risk": "LOW", "concern": "truncated response"')
    assert result["parse_error"] is True


def test_single_quotes_are_recovered():
    assert risk("{'risk': 'HIGH', 'confidence': 0.91, 'concern': 'x'}") == "HIGH"


def test_recovered_concern_preserves_apostrophes():
    result = parse_assessment('{"risk": "HIGH", "confidence": 0.91, "concern": "user\'s key is printed"')
    assert result["risk"] == "HIGH"
    assert result["concern"] == "user's key is printed"


def test_echoed_options_are_not_read_as_a_verdict():
    assert parse_assessment("Return risk LOW, MEDIUM, or HIGH.")["parse_error"]


def test_unfinished_thinking_is_a_parse_error():
    assert parse_assessment("<think>Is the risk HIGH or LOW")["parse_error"]


def test_no_assessment_is_a_parse_error():
    assert parse_assessment("I cannot help with that.")["parse_error"]
