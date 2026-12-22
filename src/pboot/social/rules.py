"""**纯规则函数** ✓ —— 五语言必须逐字一致 ✓。"""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any, Dict, List, Optional, Tuple

# **统一结果码** ✓（J19 ✓ —— 字符串值跨语言完全一致 ✓）。
CODE_OK = "OK"
CODE_INVALID_CLIENT_ID = "INVALID_CLIENT_ID"
CODE_INVALID_REDIRECT_URI = "INVALID_REDIRECT_URI"
CODE_REDIRECT_URI_NOT_ALLOWED = "REDIRECT_URI_NOT_ALLOWED"
CODE_SCOPE_NOT_ALLOWED = "SCOPE_NOT_ALLOWED"
CODE_UNSUPPORTED_RESPONSE_TYPE = "UNSUPPORTED_RESPONSE_TYPE"
CODE_INVALID_STATE = "INVALID_STATE"
CODE_STATE_EXPIRED = "STATE_EXPIRED"
CODE_INVALID_CODE = "INVALID_CODE"
CODE_INVALID_TOKEN_RESPONSE = "INVALID_TOKEN_RESPONSE"
CODE_INVALID_GRANT = "INVALID_GRANT"
CODE_INVALID_CLIENT = "INVALID_CLIENT"
CODE_UNAUTHORIZED_CLIENT = "UNAUTHORIZED_CLIENT"
CODE_UNSUPPORTED_GRANT_TYPE = "UNSUPPORTED_GRANT_TYPE"
CODE_OAUTH_ERROR = "OAUTH_ERROR"
CODE_INVALID_CODE_VERIFIER = "INVALID_CODE_VERIFIER"
CODE_INVALID_USER_RESPONSE = "INVALID_USER_RESPONSE"
CODE_INTERNAL = "INTERNAL"

# 常量 ✓（J01/J02/J04/J13/J16 ✓）。
STATE_LENGTH = 32
STATE_TTL_SECONDS = 600
PKCE_VERIFIER_MIN_LENGTH = 43
PKCE_VERIFIER_MAX_LENGTH = 128

# 敏感键集合 ✓（J16 ✓）。
SENSITIVE_KEYS = (
    "client_secret",
    "access_token",
    "refresh_token",
    "code",
    "id_token",
)

# 各 provider 的授权端点 ✓（J01 ✓）。
AUTHORIZE_ENDPOINTS = {
    "github": "https://github.com/login/oauth/authorize",
    "google": "https://accounts.google.com/o/oauth2/v2/auth",
    "wechat": "https://open.weixin.qq.com/connect/qrconnect",
    "qq": "https://graph.qq.com/oauth2.0/authorize",
}

_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"
)


def is_sensitive_key(key: str) -> bool:
    """判 **键是否敏感** ✓（J16 ✓）。"""
    if not key:
        return False
    return key.strip().lower() in SENSITIVE_KEYS


def render_params(params: Dict[str, str]) -> str:
    """渲染 **键值对** ✓（J16 ✓ —— 按**名字典序** ✓）。"""
    parts = []
    for key in sorted(params.keys()):
        value = params[key]
        if is_sensitive_key(key):
            value = "***"
        parts.append(key + "=" + value)
    return ", ".join(parts)


def encode_component(raw: str) -> str:
    """**percent-encoding** ✓（J01 ✓ —— 空格 → `+` ✓）。"""
    out = []
    for byte in raw.encode("utf-8"):
        char = chr(byte)
        if char in _UNRESERVED:
            out.append(char)
        elif byte == 0x20:
            out.append("+")
        else:
            out.append("%" + format(byte, "02X"))
    return "".join(out)


def new_state() -> str:
    """生成 **state** ✓（J02 ✓ —— 32 位小写十六进制 ✓）。"""
    return secrets.token_hex(STATE_LENGTH // 2)


def authorize_url(config: Dict[str, Any], scope: str, state: str) -> Tuple[str, str]:
    """构造 **授权 URL** ✓（J01/J05/J06/J20 ✓）。"""
    response_type = str(config.get("response_type", ""))
    if response_type and response_type.strip().lower() != "code":
        return "", CODE_UNSUPPORTED_RESPONSE_TYPE
    client_id = str(config.get("client_id", "")).strip()
    if not client_id:
        return "", CODE_INVALID_CLIENT_ID
    redirect_uri = str(config.get("redirect_uri", "")).strip()
    if not redirect_uri:
        return "", CODE_INVALID_REDIRECT_URI
    allowed_redirects = config.get("allowed_redirect_uris") or []
    if allowed_redirects and redirect_uri not in allowed_redirects:
        return "", CODE_REDIRECT_URI_NOT_ALLOWED
    allowed_scopes = config.get("allowed_scopes") or []
    if allowed_scopes:
        for item in (scope or "").split():
            if item and item not in allowed_scopes:
                return "", CODE_SCOPE_NOT_ALLOWED
    endpoint = str(config.get("authorize_endpoint", "")) or AUTHORIZE_ENDPOINTS.get(
        str(config.get("provider", "")).strip().lower(), ""
    )
    if not endpoint:
        return "", CODE_INVALID_CLIENT_ID
    parts = [
        "client_id=" + encode_component(client_id),
        "redirect_uri=" + encode_component(redirect_uri),
        "response_type=code",
        "scope=" + encode_component(scope),
        "state=" + encode_component(state),
    ]
    return endpoint + "?" + "&".join(parts), CODE_OK


def token_request_form(config: Dict[str, Any], code: str) -> Tuple[Optional[List[str]], str]:
    """构造 **code 换 token 表单** ✓（J07 ✓）。"""
    if not (code or "").strip():
        return None, CODE_INVALID_CODE
    return [
        "grant_type=authorization_code",
        "code=" + encode_component(code),
        "redirect_uri=" + encode_component(str(config.get("redirect_uri", ""))),
        "client_id=" + encode_component(str(config.get("client_id", ""))),
        "client_secret=" + encode_component(str(config.get("client_secret", ""))),
    ], CODE_OK


def refresh_request_form(config: Dict[str, Any], refresh_token: str) -> Tuple[Optional[List[str]], str]:
    """构造 **刷新 token 表单** ✓（J11 ✓）。"""
    if not (refresh_token or "").strip():
        return None, CODE_INVALID_TOKEN_RESPONSE
    return [
        "grant_type=refresh_token",
        "refresh_token=" + encode_component(refresh_token),
        "client_id=" + encode_component(str(config.get("client_id", ""))),
        "client_secret=" + encode_component(str(config.get("client_secret", ""))),
    ], CODE_OK


def revoke_request_form(config: Dict[str, Any], token: str) -> Tuple[Optional[List[str]], str]:
    """构造 **注销 token 表单** ✓（J12 ✓）。"""
    if not (token or "").strip():
        return None, CODE_INVALID_TOKEN_RESPONSE
    return [
        "token=" + encode_component(token),
        "client_id=" + encode_component(str(config.get("client_id", ""))),
        "client_secret=" + encode_component(str(config.get("client_secret", ""))),
    ], CODE_OK


def parse_token_response(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """解析 **token 响应** ✓（J08 ✓）。"""
    access = str(raw.get("access_token", "") or "")
    if not access.strip():
        return None, CODE_INVALID_TOKEN_RESPONSE
    token_type = str(raw.get("token_type", "") or "")
    if not token_type.strip():
        token_type = "bearer"
    expires_in = raw.get("expires_in", 0)
    try:
        expires_value = int(expires_in)
    except (TypeError, ValueError):
        expires_value = 0
    return {
        "access_token": access,
        "token_type": token_type,
        "expires_in": expires_value,
        "refresh_token": str(raw.get("refresh_token", "") or ""),
    }, CODE_OK


def map_oauth_error(error_code: str) -> str:
    """映射 **OAuth 错误** ✓（J09 ✓）。"""
    lower = (error_code or "").strip().lower()
    if lower == "invalid_grant":
        return CODE_INVALID_GRANT
    if lower == "invalid_client":
        return CODE_INVALID_CLIENT
    if lower == "unauthorized_client":
        return CODE_UNAUTHORIZED_CLIENT
    if lower == "unsupported_grant_type":
        return CODE_UNSUPPORTED_GRANT_TYPE
    return CODE_OAUTH_ERROR


def is_token_expired(expires_in: int, elapsed: int) -> bool:
    """判 **token 是否过期** ✓（J10 ✓）。"""
    return elapsed >= expires_in


def pkce_challenge(verifier: str) -> Tuple[str, str]:
    """计算 **PKCE challenge** ✓（J13 ✓ —— base64url(sha256(verifier)) ✓ 无填充 ✓）。"""
    if len(verifier) < PKCE_VERIFIER_MIN_LENGTH or len(verifier) > PKCE_VERIFIER_MAX_LENGTH:
        return "", CODE_INVALID_CODE_VERIFIER
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return encoded, CODE_OK


def map_profile(provider: str, raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, str]], str]:
    """映射 **用户信息** ✓（J14/J15 ✓）。"""
    user_id = ""
    identifier = raw.get("id")
    if isinstance(identifier, bool):
        user_id = ""
    elif isinstance(identifier, (int, float)):
        value = float(identifier)
        user_id = str(int(value)) if value == int(value) else str(value)
    elif identifier is not None:
        user_id = str(identifier).strip()
    if not user_id:
        return None, CODE_INVALID_USER_RESPONSE
    nickname = str(raw.get("name", "") or "").strip()
    if not nickname:
        nickname = str(raw.get("login", "") or "").strip()
    if not nickname:
        nickname = user_id
    return {
        "provider": provider,
        "user_id": user_id,
        "nickname": nickname,
        "email": str(raw.get("email", "") or "").strip(),
        "avatar": str(raw.get("avatar_url", "") or "").strip(),
    }, CODE_OK
