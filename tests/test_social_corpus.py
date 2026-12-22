"""**SOCIAL 语料对照** ✓（J01~J20 ✓）。"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

import pytest

from pboot.social import (
    AUTHORIZE_ENDPOINTS,
    CODE_INTERNAL,
    CODE_INVALID_CLIENT,
    CODE_INVALID_CLIENT_ID,
    CODE_INVALID_CODE,
    CODE_INVALID_CODE_VERIFIER,
    CODE_INVALID_GRANT,
    CODE_INVALID_REDIRECT_URI,
    CODE_INVALID_STATE,
    CODE_INVALID_TOKEN_RESPONSE,
    CODE_INVALID_USER_RESPONSE,
    CODE_OAUTH_ERROR,
    CODE_OK,
    CODE_REDIRECT_URI_NOT_ALLOWED,
    CODE_SCOPE_NOT_ALLOWED,
    CODE_STATE_EXPIRED,
    CODE_UNAUTHORIZED_CLIENT,
    CODE_UNSUPPORTED_GRANT_TYPE,
    CODE_UNSUPPORTED_RESPONSE_TYPE,
    PKCE_VERIFIER_MAX_LENGTH,
    PKCE_VERIFIER_MIN_LENGTH,
    SENSITIVE_KEYS,
    STATE_LENGTH,
    STATE_TTL_SECONDS,
    StateStore,
    authorize_url,
    is_sensitive_key,
    is_token_expired,
    map_oauth_error,
    map_profile,
    new_state,
    parse_token_response,
    refresh_request_form,
    render_params,
    revoke_request_form,
    token_request_form,
    pkce_challenge,
)

CORPUS = os.path.join(os.path.dirname(__file__), "..", "testdata", "social_corpus.json")


def corpus() -> Dict[str, Any]:
    """读语料 ✓。"""
    with open(CORPUS, "r", encoding="utf-8") as handle:
        return json.load(handle)


def items(section: str) -> List[Dict[str, Any]]:
    """取段落 ✓。"""
    return corpus().get(section, [])


def config(item: Dict[str, Any]) -> Dict[str, Any]:
    """按语料造**授权配置** ✓。"""
    return {
        "provider": item.get("provider", ""),
        "client_id": item.get("client_id", ""),
        "client_secret": item.get("client_secret", ""),
        "redirect_uri": item.get("redirect_uri", ""),
        "response_type": item.get("response_type", ""),
        "allowed_redirect_uris": item.get("allowed_redirect_uris", []),
        "allowed_scopes": item.get("allowed_scopes", []),
    }


def test_corpus_authorize() -> None:
    """核对**授权 URL** ✓（J01/J02/J05/J06/J20 ✓）。"""
    for item in items("authorize_cases"):
        item_id = item["id"]
        state = new_state() if item.get("generate_state") else item.get("state", "")
        url, code = authorize_url(config(item), item.get("scope", ""), state)
        assert code == item["expect_code"], item_id
        if code != CODE_OK:
            continue
        if "expect_url" in item:
            assert url == item["expect_url"], item_id
        if "expect_state_length" in item:
            assert len(state) == int(item["expect_state_length"]), item_id
            assert all(c in "0123456789abcdef" for c in state), item_id


def test_corpus_state() -> None:
    """核对 **state 校验** ✓（J03/J04/J18 ✓）。"""
    for item in items("state_cases"):
        item_id = item["id"]
        store = StateStore(600)
        action = item["action"]
        if action == "verify_missing":
            assert store.verify("nope") == item["expect_code"], item_id
        elif action == "verify_ok":
            store.put("st")
            assert store.verify("st") == item["expect_code"], item_id
        elif action == "verify_twice":
            store.put("st")
            store.verify("st")
            assert store.verify("st") == item["expect_code"], item_id
        elif action == "verify_expired":
            expired = StateStore(-1)
            expired.put("st")
            assert expired.verify("st") == item["expect_code"], item_id
        elif action == "consume_once":
            store.put("st")
            assert store.verify("st") == item["expect_code"], item_id
            assert store.verify("st") == item["expect_second_code"], item_id


def test_corpus_token() -> None:
    """核对 **token 表单 / 解析 / 映射** ✓（J07~J15 ✓）。"""
    for item in items("token_cases"):
        item_id = item["id"]
        action = item.get("action", "")
        cfg = config(item)
        if action == "parse_token":
            token, code = parse_token_response(item.get("token_json", {}))
            if "expect_code" in item:
                assert code == item["expect_code"], item_id
                continue
            assert token is not None, item_id
            assert token["access_token"] == item["expect_access_token"], item_id
            assert token["token_type"] == item["expect_token_type"], item_id
            assert token["expires_in"] == int(item["expect_expires_in"]), item_id
            assert token["refresh_token"] == item["expect_refresh_token"], item_id
            continue
        if action == "map_error":
            assert map_oauth_error(item["error"]) == item["expect_code"], item_id
            continue
        if action == "is_expired":
            assert is_token_expired(int(item["expires_in"]), int(item["elapsed"])) == item[
                "expect_expired"
            ], item_id
            continue
        if action == "pkce_challenge":
            challenge, code = pkce_challenge(item["code_verifier"])
            assert code == item["expect_code"], item_id
            if "expect_challenge_length" in item:
                assert len(challenge) == int(item["expect_challenge_length"]), item_id
            continue
        if "refresh_token" in item:
            form, code = refresh_request_form(cfg, item["refresh_token"])
            assert code == item["expect_code"], item_id
            if code == CODE_OK:
                assert_form(item_id, form, item)
            continue
        if "token" in item:
            form, code = revoke_request_form(cfg, item["token"])
            assert code == item["expect_code"], item_id
            if code == CODE_OK:
                assert_form(item_id, form, item)
            continue
        if "code_verifier" in item:
            _, code = pkce_challenge(item["code_verifier"])
            assert code == item["expect_code"], item_id
            continue
        if "code" in item:
            form, code = token_request_form(cfg, item["code"])
            assert code == item["expect_code"], item_id
            if code == CODE_OK:
                assert_form(item_id, form, item)


def assert_form(item_id: str, form: List[str], item: Dict[str, Any]) -> None:
    """核对**表单项** ✓（J07/J11/J12 ✓ —— 顺序固定 ✓）。"""
    expected = item.get("expect_form", [])
    if not expected:
        return
    assert len(form) == len(expected), item_id
    for index, value in enumerate(expected):
        assert form[index] == value, item_id


def test_corpus_profile() -> None:
    """核对**用户信息映射与脱敏** ✓（J14~J16 ✓）。"""
    for item in items("profile_cases"):
        item_id = item["id"]
        if "user_json" in item:
            profile, code = map_profile(item.get("provider", ""), item["user_json"])
            if "expect_code" in item:
                assert code == item["expect_code"], item_id
                continue
            assert profile is not None, item_id
            assert profile["provider"] == item["expect_provider"], item_id
            assert profile["user_id"] == item["expect_user_id"], item_id
            assert profile["nickname"] == item["expect_nickname"], item_id
            assert profile["email"] == item["expect_email"], item_id
            assert profile["avatar"] == item["expect_avatar"], item_id
            continue
        params = {str(k): str(v) for k, v in (item.get("params") or {}).items()}
        assert render_params(params) == item["expect_render"], item_id


def test_corpus_defaults() -> None:
    """核对**默认值与常量** ✓（J01/J02/J04/J06/J13/J16/J19 ✓）。"""
    node = corpus()["defaults_case"]
    assert node["state_length"] == STATE_LENGTH, "state 长度"
    assert node["state_ttl_seconds"] == STATE_TTL_SECONDS, "state TTL"
    assert node["pkce_verifier_min_length"] == PKCE_VERIFIER_MIN_LENGTH, "PKCE 下限"
    assert node["pkce_verifier_max_length"] == PKCE_VERIFIER_MAX_LENGTH, "PKCE 上限"
    for key in node["sensitive_keys"]:
        assert is_sensitive_key(key), "应判为敏感"
    codes = [
        CODE_OK,
        CODE_INVALID_CLIENT_ID,
        CODE_INVALID_REDIRECT_URI,
        CODE_REDIRECT_URI_NOT_ALLOWED,
        CODE_SCOPE_NOT_ALLOWED,
        CODE_UNSUPPORTED_RESPONSE_TYPE,
        CODE_INVALID_STATE,
        CODE_STATE_EXPIRED,
        CODE_INVALID_CODE,
        CODE_INVALID_TOKEN_RESPONSE,
        CODE_INVALID_GRANT,
        CODE_INVALID_CLIENT,
        CODE_UNAUTHORIZED_CLIENT,
        CODE_UNSUPPORTED_GRANT_TYPE,
        CODE_OAUTH_ERROR,
        CODE_INVALID_CODE_VERIFIER,
        CODE_INVALID_USER_RESPONSE,
        CODE_INTERNAL,
    ]
    for code in node["expect_codes"]:
        assert code in codes, "缺错误码"
