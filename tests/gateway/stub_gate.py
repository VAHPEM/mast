"""Gate plugins for the tests."""
from mast.gateway.gate import Decision


class DenyTool:
    def __init__(self, options):
        self.tool = options.get("deny_tool", "")

    def check(self, ctx):
        if ctx.tool == self.tool:
            return Decision("deny", f"plugin denies {ctx.tool}", {"tainted": ctx.tainted})
        return Decision("allow", "plugin allows")


class AsyncConfirmAll:
    def __init__(self, options):
        pass

    async def check(self, ctx):
        return Decision("confirm", "plugin wants a human", {})


class Exploding:
    def __init__(self, options):
        pass

    def check(self, ctx):
        raise RuntimeError("plugin bug")


class WrongType:
    def __init__(self, options):
        pass

    def check(self, ctx):
        return "allow"
