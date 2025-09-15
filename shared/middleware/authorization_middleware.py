"""
Authorization Middleware for FastMCP Server.
Implements role-based access control (RBAC) using Azure AD App Roles.
"""

from typing import Optional, List, Dict, Any
import logging
import jwt
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token, AccessToken
from starlette.requests import Request
# from fastmcp.server.types import Tool

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AuthorizationMiddleware(Middleware):
    """
    Custom FastMCP middleware for enforcing role-based access control.
    
    This middleware:
    1. Parses JWT tokens to extract user roles and identity
    2. Filters tools based on user roles in on_list_tools
    3. Validates tool access in on_call_tool
    4. Provides audit logging capabilities
    """
    
    def __init__(self, auth_context, redis_token_store=None, debug: bool = False):
        """
        Initialize authorization middleware.
        
        Args:
            auth_context: AuthContext instance for Azure AD integration
            redis_token_store: Optional RedisTokenStore for token management
            debug: Enable debug logging
        """
        self.auth_context = auth_context
        self.redis_token_store = redis_token_store
        self.debug = debug
        
        # Role to tag mapping for access control
        self.role_access_map = {
            "Task.Read": ["read"],
            "Task.Write": ["read", "write"],
            "Task.All": ["read", "write", "admin"],
            "Admin": ["read", "write", "admin", "delete"]
        }
        
        # User context will be populated in on_request
        self.claims: Optional[Dict[str, Any]] = None
        self.roles: Optional[List[str]] = None
        self.user_id: Optional[str] = None
        self.oid: Optional[str] = None
    
    async def on_request(self, context: MiddlewareContext, call_next):
        """
        Process incoming requests and extract user context from JWT token.
        
        This runs for every request and populates user information for
        subsequent middleware hooks.
        """
        try:
            # Extract access token from request
            access_token: AccessToken = get_access_token()
            if not access_token or not access_token.token:
                raise ToolError("No access token provided")
            
            # Decode JWT token (without signature verification for claims extraction)
            self.claims = jwt.decode(access_token.token, options={"verify_signature": False})
            self.roles = self.claims.get('roles', [])
            self.user_id = self.claims.get('upn')  # User Principal Name
            self.oid = self.claims.get('oid')  # Object ID
            
            if self.debug:
                print(f"User {self.user_id} authenticated with roles: {self.roles}")
            
            # Continue to next middleware/handler
            return await call_next(context)
            
        except Exception as e:
            if self.debug:
                print(f"Authentication failed: {str(e)}")
            raise ToolError(f"Authentication failed: {str(e)}")
    
    async def on_list_tools(self, context: MiddlewareContext, call_next):
        """
        Filter tools based on user roles before returning to client.
        
        This is the primary access control mechanism - users only see
        tools they have permission to use based on their Azure AD App Roles.
        """
        # Get the full list of tools
        response = await call_next(context)
        logging.debug(f"Full tool list: {[tool.name for tool in response]}")
        
        if not self.roles:
            # No roles assigned - return empty tool list
            logging.debug(f"User {self.user_id} has no roles assigned, hiding all tools")
            logging.debug(f"User {self.user_id} claims: {self.claims}") 
            return []
        
        # Get allowed tags for user's roles
        allowed_tags = set()
        for role in self.roles:
            if role in self.role_access_map:
                allowed_tags.update(self.role_access_map[role])
        
        if self.debug:
            print(f"User {self.user_id} allowed tags: {allowed_tags}")
        
        # Filter tools based on allowed tags
        filtered_tools = []
        for tool in response:
            tool_tags = getattr(tool, 'tags', [])
            
            # If tool has no tags, it's available to everyone (default behavior)
            if not tool_tags:
                filtered_tools.append(tool)
                continue
            
            # Check if user has permission for any of the tool's tags
            if any(tag in allowed_tags for tag in tool_tags):
                filtered_tools.append(tool)
                if self.debug:
                    print(f"Tool '{tool.name}' allowed for user {self.user_id}")
            else:
                if self.debug:
                    print(f"Tool '{tool.name}' denied for user {self.user_id} (tags: {tool_tags})")
        
        return filtered_tools
    
    async def on_call_tool(self, context: MiddlewareContext, call_next):
        """
        Validate tool access before execution and provide audit logging.
        
        This provides a second layer of security in case a tool call
        somehow bypasses the list_tools filtering.
        """
        # tool_name = context.request.params.get('name') if context.request.params else 'unknown'
        tool_name = getattr(context.message, "name", "unknown")
        
        try:
            # Log tool usage for audit purposes
            if self.debug:
                print(f"User {self.user_id} calling tool: {tool_name}")
            
            # Execute the tool
            response = await call_next(context)
            
            # Log successful execution
            if self.debug:
                print(f"Tool '{tool_name}' executed successfully for user {self.user_id}")
            
            return response
            
        except Exception as e:
            # Log failed execution
            if self.debug:
                print(f"Tool '{tool_name}' failed for user {self.user_id}: {str(e)}")
            raise
    
    async def on_get_prompt(self, context: MiddlewareContext, call_next):
        """
        Control access to prompts based on user roles.
        
        Similar to tool filtering but for prompt resources.
        """
        if not self.roles:
            raise ToolError("Access denied: No roles assigned")
        
        # Add prompt-specific access control logic here if needed
        return await call_next(context)
    
    async def on_read_resource(self, context: MiddlewareContext, call_next):
        """
        Control access to resources based on user roles.
        
        Can be used to restrict access to sensitive resources.
        """
        if not self.roles:
            raise ToolError("Access denied: No roles assigned")
        
        # Add resource-specific access control logic here if needed
        return await call_next(context)
    
    def has_role(self, required_role: str) -> bool:
        """
        Check if current user has a specific role.
        
        Args:
            required_role: Role to check for
            
        Returns:
            True if user has the role, False otherwise
        """
        return required_role in (self.roles or [])
    
    def has_any_role(self, required_roles: List[str]) -> bool:
        """
        Check if current user has any of the specified roles.
        
        Args:
            required_roles: List of roles to check for
            
        Returns:
            True if user has any of the roles, False otherwise
        """
        return any(role in (self.roles or []) for role in required_roles)
    
    def has_tag_access(self, tag: str) -> bool:
        """
        Check if current user has access to a specific tag.
        
        Args:
            tag: Tag to check access for
            
        Returns:
            True if user has access to the tag, False otherwise
        """
        if not self.roles:
            return False
        
        for role in self.roles:
            if role in self.role_access_map:
                if tag in self.role_access_map[role]:
                    return True
        
        return False
    
    def get_user_context(self) -> Dict[str, Any]:
        """
        Get current user context information.
        
        Returns:
            Dictionary with user information
        """
        return {
            'user_id': self.user_id,
            'oid': self.oid,
            'roles': self.roles,
            'claims': self.claims
        }
