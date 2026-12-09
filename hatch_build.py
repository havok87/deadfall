"""Include the verified static frontend and bundled skills in release wheels."""

from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        frontend = root / "web" / "out"
        if self.target_name == "sdist":
            if not frontend.is_dir():
                raise RuntimeError("Build the static frontend before creating a source release")
            build_data["force_include"][str(frontend)] = "web/out"
            return
        if self.target_name != "wheel":
            return
        # SQL migrations under deadfall/ are included by package discovery.
        # Force-including them again creates duplicate wheel archive paths.
        build_data["force_include"][str(root / "skills")] = "deadfall/bundled/skills"
        wordlists = root / "wordlists"
        if wordlists.is_dir():
            build_data["force_include"][str(wordlists)] = "deadfall/bundled/wordlists"
        resources = root / "scripts" / "poc"
        if resources.is_dir():
            build_data["force_include"][str(resources)] = "deadfall/bundled/scripts/poc"
        if frontend.is_dir():
            build_data["force_include"][str(frontend)] = "deadfall/bundled/web"
        elif version != "editable":
            raise RuntimeError("Build the static frontend first: cd web && npm ci --ignore-scripts && npm run build:static")
