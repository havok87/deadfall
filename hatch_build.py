"""Include the verified static frontend and bundled skills in release wheels."""

from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        if self.target_name != "wheel":
            return
        root = Path(self.root)
        build_data["force_include"][str(root / "skills")] = "deadfall/bundled/skills"
        resources = root / "scripts" / "poc"
        if resources.is_dir():
            build_data["force_include"][str(resources)] = "deadfall/bundled/scripts/poc"
        frontend = root / "web" / "out"
        if frontend.is_dir():
            build_data["force_include"][str(frontend)] = "deadfall/bundled/web"
        elif version != "editable":
            raise RuntimeError("Build the static frontend first: cd web && npm ci --ignore-scripts && npm run build:static")
