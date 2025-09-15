"""
Redis Token Store for secure token and authorization code management.
Handles token storage with TTL and one-time auth code generation.
"""

import redis
import logging
import json
import time
import uuid
from redis_entraid.cred_provider import create_from_default_azure_credential

from typing import Optional

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

class RedisTokenStore:
    """Lightweight token manager using Azure Redis for secure storage."""
    
    def __init__(self, host: str, port: int, password: Optional[str] = None, ssl: bool = True, prefix: str = "token", username: Optional[str] = None, azure_ad: bool = False, azure_credential: Optional[object] = None, azure_scope: Optional[str] = None, auth_mode: str = "auto", decode_responses: bool = False, socket_timeout: int = 20, socket_connect_timeout: int = 20):
        """
        Initialize Redis connection for token storage.

        This constructor mirrors the connection pattern used in test_redis.py:
        - Supports access-key (username/password) and AAD (redis_entraid) auth
        - auth_mode: 'auto'|'key'|'aad' (auto prefers key if password provided)
        - decode_responses: whether Redis should decode responses to str
        - socket timeouts matching test helper
        """
        self.host = host
        self.port = port
        self.ssl = ssl
        self.prefix = prefix
        self.username = username
        self._static_password = password
        # Backwards compat: if azure_ad True and auth_mode default, prefer AAD
        if azure_ad and auth_mode == "auto":
            auth_mode = "aad"
        self.auth_mode = auth_mode
        self.azure_scope = azure_scope
        self._azure_credential = azure_credential
        self.decode_responses = decode_responses
        self.socket_timeout = socket_timeout
        self.socket_connect_timeout = socket_connect_timeout

        # Decide which auth to use
        use_key = (self.auth_mode == "key") or (self.auth_mode == "auto" and self._static_password is not None)
        use_aad = (self.auth_mode == "aad") or (self.auth_mode == "auto" and not use_key)

        # Build client
        # if use_aad:
        #     try:
        #         from redis_entraid.cred_provider import create_from_default_azure_credential
        #     except Exception as e:
        #         # If provider not available but a password exists, fall back to key-based auth
        #         if use_key:
        #             use_aad = False
        #         else:
        #             raise RuntimeError("redis_entraid.cred_provider not available and no access key provided: " + str(e))

        if use_aad:
            if self.azure_scope is None:
                raise RuntimeError("azure_scope is required when auth_mode includes 'aad'")
            scopes = (self.azure_scope,) if isinstance(self.azure_scope, str) else tuple(self.azure_scope)
            credential_provider = create_from_default_azure_credential(scopes)

            self.client = redis.Redis(
                host=self.host,
                port=self.port,
                # username=self.username,
                ssl=self.ssl,
                ssl_cert_reqs=None,
                credential_provider=credential_provider,
                decode_responses=self.decode_responses,
                socket_timeout=self.socket_timeout,
                socket_connect_timeout=self.socket_connect_timeout,
            )
            logging.debug("Initialized Redis client with AAD authentication")
            logging.debug(f"Client config: host={self.host}, port={self.port}, ssl={self.ssl} ")

        else:
            # Standard password-based auth
            self.client = redis.Redis(
                host=self.host,
                port=self.port,
                username=self.username,
                password=self._static_password,
                ssl=self.ssl,
                ssl_cert_reqs=None,
                decode_responses=self.decode_responses,
                socket_timeout=self.socket_timeout,
                socket_connect_timeout=self.socket_connect_timeout,
            )

    def refresh_azure_token(self) -> None:
        """Refresh Azure AD token and recreate Redis client."""
        if not self.azure_ad:
            return
        self._ensure_azure_credential()
        token = self._azure_credential.get_token(self.azure_scope)
        redis_password = token.token
        # Recreate client with new token
        self.client = redis.Redis(
            host=self.host,
            port=self.port,
            username=self.username,
            password=redis_password,
            ssl=self.ssl,
            ssl_cert_reqs=None
        )
    
    def _make_key(self, user_oid: str) -> str:
        """Generate Redis key for user token storage."""
        return f"{self.prefix}:{user_oid}"
    
    def _make_authcode_key(self, auth_code: str) -> str:
        """Generate Redis key for auth code storage."""
        return f"authcode:{auth_code}"
    
    def save_token(self, user_oid: str, token_data: dict) -> None:
        """
        Save token data for a user with automatic expiration.
        
        Args:
            user_oid: User object identifier from Azure AD
            token_data: Token information including access_token, refresh_token, etc.
        """
        logging.debug(f"Saving token for user {user_oid}: {token_data}")
        key = self._make_key(user_oid)
        ttl = int(token_data.get("expires_at", time.time() + 3600) - time.time())
        self.client.set(key, json.dumps(token_data), ex=ttl)
        logging.debug(f"Token saved for user {user_oid} with TTL {ttl} seconds")

    def load_token(self, user_oid: str) -> Optional[dict]:
        """
        Load token data for a user.
        
        Args:
            user_oid: User object identifier from Azure AD
            
        Returns:
            Token data dictionary or None if not found/expired
        """
        val = self.client.get(self._make_key(user_oid))
        logging.debug(f"Loaded token for user {user_oid}: {val}")
        abc = json.loads(val)
        logging.debug(f"Decoded token data: {abc}")
        return json.loads(val) if val else None
    
    def set_auth_code(self, auth_code: str, user_oid: str, ttl: int = 120) -> None:
        """
        Store one-time authorization code for secure token exchange.
        
        Args:
            auth_code: Unique authorization code
            user_oid: User object identifier
            ttl: Time-to-live in seconds (default: 2 minutes)
        """
        key = self._make_authcode_key(auth_code)
        self.client.set(key, user_oid, ex=ttl)
    
    def get_auth_code(self, auth_code: str) -> Optional[str]:
        """
        Retrieve user OID from authorization code.
        
        Args:
            auth_code: Authorization code to lookup
            
        Returns:
            User OID if code is valid, None otherwise
        """
        key = self._make_authcode_key(auth_code)
        val = self.client.get(key)
        logging.debug(f"Retrieved auth code {auth_code}: {val}")
        # return val.decode() if val else None
        return val
    
    def delete_auth_code(self, auth_code: str) -> None:
        """
        Delete authorization code after use (one-time use enforcement).
        
        Args:
            auth_code: Authorization code to delete
        """
        key = self._make_authcode_key(auth_code)
        self.client.delete(key)
    
    def refresh_token(self, user_oid: str, new_token_data: dict) -> None:
        """
        Update stored token data (useful for token refresh scenarios).
        
        Args:
            user_oid: User object identifier
            new_token_data: Updated token information
        """
        self.save_token(user_oid, new_token_data)
    
    def is_token_valid(self, user_oid: str) -> bool:
        """
        Check if user has a valid (non-expired) token.
        
        Args:
            user_oid: User object identifier
            
        Returns:
            True if token exists and is valid, False otherwise
        """
        token_data = self.load_token(user_oid)
        if not token_data:
            return False
        
        expires_at = token_data.get("expires_at", 0)
        return time.time() < expires_at
    
    def cleanup_expired_tokens(self) -> int:
        """
        Clean up expired tokens (Redis handles this automatically with TTL,
        but this method is available for manual cleanup if needed).
        
        Returns:
            Number of tokens cleaned up
        """
        # Note: Redis automatically removes expired keys with TTL
        # This is a placeholder for additional cleanup logic if needed
        return 0
