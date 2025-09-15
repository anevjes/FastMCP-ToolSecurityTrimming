"""
Azure AD Authentication Context for MCP Server.
Encapsulates MSAL setup and JWT verification for FastMCP integration.
"""

import time
import logging
from typing import Optional, Dict, Any
from msal import ConfidentialClientApplication
from fastmcp.server.auth.providers.jwt import JWTVerifier


logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)


class AuthContext:
    """Azure AD authentication helper for MCP Server with MSAL and JWT verification."""
    
    def __init__(self, tenant_id: str, client_id: str, client_secret: str):
        """
        Initialize Azure AD authentication context.
        
        Args:
            tenant_id: Azure AD tenant identifier
            client_id: Application (client) ID from Azure App Registration
            client_secret: Client secret from Azure App Registration
        """
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        
        # Define the scope for API access
        self.scope = [f"api://{client_id}/access_as_user"]
        
        # Azure AD authority URL
        self.authority = f"https://login.microsoftonline.com/{tenant_id}"
        
        # Initialize MSAL Confidential Client Application
        self.msal_app = ConfidentialClientApplication(
            client_id=client_id,
            client_credential=client_secret,
            authority=self.authority
        )
        
        # Initialize JWT Bearer Auth for FastMCP
        self.bearer_auth = JWTVerifier(
            jwks_uri=f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys",
            issuer=f"https://login.microsoftonline.com/{tenant_id}/v2.0",
            audience=client_id
        )
    
    def get_authorization_url(self, redirect_uri: str, state: Optional[str] = None) -> Dict[str, Any]:
        """
        Generate authorization URL for OAuth flow initiation.
        
        Args:
            redirect_uri: Callback URL after authentication
            state: Optional state parameter for CSRF protection
            
        Returns:
            Dictionary containing auth_uri and flow state
        """
        flow = self.msal_app.initiate_auth_code_flow(
            scopes=self.scope,
            redirect_uri=redirect_uri,
            state=state
        )
        logging.debug(f"Initiated auth code flow: {flow}")
        return flow
    
    def acquire_token_by_auth_code(self, auth_code_flow: Dict[str, Any], auth_response: Dict[str, str]) -> Dict[str, Any]:
        """
        Exchange authorization code for access tokens.
        
        Args:
            auth_code_flow: Flow object from initiate_auth_code_flow
            auth_response: Authorization response containing the code
            
        Returns:
            Token response with access_token, refresh_token, and claims
        """
        result = self.msal_app.acquire_token_by_auth_code_flow(
            auth_code_flow, 
            auth_response
        )
        
        if "error" in result:
            raise Exception(f"Token acquisition failed: {result.get('error_description', result['error'])}")
        
        return result
    
    def acquire_token_by_refresh_token(self, refresh_token: str) -> Dict[str, Any]:
        """
        Refresh access token using refresh token.
        
        Args:
            refresh_token: Valid refresh token
            
        Returns:
            New token response
        """
        result = self.msal_app.acquire_token_by_refresh_token(
            refresh_token, 
            scopes=self.scope
        )
        
        if "error" in result:
            raise Exception(f"Token refresh failed: {result.get('error_description', result['error'])}")
        
        return result
    
    def get_token_claims(self, access_token: str) -> Dict[str, Any]:
        """
        Extract claims from JWT access token without verification.
        (For debugging purposes - use bearer_auth for verified claims)
        
        Args:
            access_token: JWT access token
            
        Returns:
            Token claims dictionary
        """
        import jwt
        return jwt.decode(access_token, options={"verify_signature": False})
    
    def get_user_roles(self, access_token: str) -> list:
        """
        Extract user roles from JWT token.
        
        Args:
            access_token: JWT access token
            
        Returns:
            List of user roles from Azure AD App Roles
        """
        claims = self.get_token_claims(access_token)
        return claims.get('roles', [])
    
    def get_user_info(self, access_token: str) -> Dict[str, str]:
        """
        Extract user information from JWT token.
        
        Args:
            access_token: JWT access token
            
        Returns:
            Dictionary with user information (oid, upn, name, etc.)
        """
        claims = self.get_token_claims(access_token)
        return {
            'oid': claims.get('oid'),  # Object ID
            'upn': claims.get('upn'),  # User Principal Name
            'name': claims.get('name'),  # Display Name
            'preferred_username': claims.get('preferred_username'),
            'email': claims.get('email'),
            'tenant_id': claims.get('tid')
        }
    
    def is_token_expired(self, token_data: Dict[str, Any]) -> bool:
        """
        Check if token is expired based on expires_at timestamp.
        
        Args:
            token_data: Token data dictionary with expires_at field
            
        Returns:
            True if token is expired, False otherwise
        """
        expires_at = token_data.get("expires_at", 0)
        return time.time() >= expires_at
    
    def get_accounts(self) -> list:
        """
        Get cached accounts for silent token acquisition.
        
        Returns:
            List of cached accounts
        """
        return self.msal_app.get_accounts()
    
    def acquire_token_silent(self, account: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Attempt to acquire token silently using cached account.
        
        Args:
            account: Account object from get_accounts()
            
        Returns:
            Token response if successful, None otherwise
        """
        result = self.msal_app.acquire_token_silent(
            scopes=self.scope,
            account=account
        )
        
        if "error" in result:
            return None
        
        return result
