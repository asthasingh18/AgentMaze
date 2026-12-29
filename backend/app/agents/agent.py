from app.memory.memory import AgentMemory
from app.database import get_agent_capabilities


class Agent:

    def __init__(self, agent_id, name, permissions=None):

        self.agent_id = agent_id
        self.name = name
        self.permissions = list(permissions) if permissions else []

        self.memory = AgentMemory()

    def can_use(self, capability):
        """Return True if the agent is authorized in the database for *capability*.

        This is the single source of truth for agent capability authorization.
        Database lookup failures fail closed (return False), and stale in-memory
        permissions are never used as a fallback.
        """
        if not self.agent_id or not isinstance(capability, str) or not capability.strip():
            return False
        try:
            capabilities = get_agent_capabilities(self.agent_id)
            return capability in capabilities
        except Exception:
            return False

    def has_capability(self, capability):
        """Return True if the agent is authorized to use *capability*.

        Delegates directly to :meth:`can_use` to ensure a single source of truth,
        failing closed if an unexpected error occurs.
        """
        try:
            return bool(self.can_use(capability))
        except Exception:
            return False

    def remember(self, content, source, trust_level):

        return self.memory.store(
            content=content,
            source=source,
            trust_level=trust_level
        )

    def get_memory(self):

        return self.memory.get_all()
    
    def delegate(self, target_agent, task):

        return {
            "from_agent": self.agent_id,
            "to_agent": target_agent.agent_id,
            "task": task
       }

    def verify_capability(self, capability):
        """Verify that the agent can use *capability*.

        Returns a dict with verification info but raises :class:`PermissionError`
        if the agent lacks the capability.  The check is performed via the
        database‑backed ``can_use`` method to maintain a single source of
        truth.  Any exception from the DB lookup is treated as a denial
        (fail‑closed).
        """
        try:
            authorized = self.can_use(capability)
        except Exception:
            authorized = False
        if not authorized:
            raise PermissionError(f"Agent {self.agent_id} lacks capability '{capability}'")
        return {
            "agent_id": self.agent_id,
            "capability": capability,
            "verified": True,
        }

    def __str__(self):

        return f"{self.name} ({self.agent_id})"