"""Bedrock Converse message conversion."""
from gws_auditor.ai.providers.base import Message, ToolCall
from gws_auditor.ai.providers.bedrock_provider import BedrockProvider


def test_parallel_tool_results_share_one_user_message():
    provider = BedrockProvider.__new__(BedrockProvider)  # no boto3 client needed
    system, msgs = provider._to_api_messages([
        Message(role="system", content="sys"),
        Message(role="user", content="what fails?"),
        Message(role="assistant", content="", tool_calls=[
            ToolCall(id="a", name="list_failures", arguments={}),
            ToolCall(id="b", name="list_risk_reports", arguments={}),
        ]),
        Message(role="tool", content="r1", tool_call_id="a"),
        Message(role="tool", content="r2", tool_call_id="b"),
        Message(role="user", content="and the high ones?"),
    ])
    assert system == [{"text": "sys"}]
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    results = [b["toolResult"]["toolUseId"] for b in msgs[2]["content"] if "toolResult" in b]
    assert results == ["a", "b"]
    assert msgs[2]["content"][-1] == {"text": "and the high ones?"}
