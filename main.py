"""Fire CLI wrapper for the GLSA-to-OVAL commands."""

from typing import Optional

import fire
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from glsa_parser import glsa_to_oval
from glsa_parser.glsa_to_oval import DEFAULT_DATA_DIR
from glsa_parser.snapshot import feed_entries

console = Console()


class ToolCLI:
    """CLI commands for syncing GLSAs and generating OVAL feeds."""

    def sync(self, data_dir: str = DEFAULT_DATA_DIR, source: str = "git") -> None:
        """Sync GLSA advisory data from the configured repository."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Syncing GLSA advisories...", total=None)
            glsa_to_oval.sync_glsa(data_dir, source)
            progress.remove_task(task)
        table = Table(title="GLSA Sync")
        table.add_column("Directory", style="cyan")
        table.add_column("Status", style="magenta")
        table.add_row(data_dir, "Complete")
        console.print(table)

    def feed(self, limit: int = 5) -> None:
        """List the newest advisories in the GLSA RSS feed."""
        table = Table(title="Latest GLSAs")
        for column in ("Title", "Link", "Published"):
            table.add_column(column)
        for entry in feed_entries()[:limit]:
            table.add_row(entry.get("title", ""), entry.get("link", ""), entry.get("published", "N/A"))
        console.print(table)

    def generate(
        self,
        data_dir: str = DEFAULT_DATA_DIR,
        output_file: Optional[str] = None,
        offline: bool = False,
        cache_path: str = "./cve_cache.json",
    ) -> str:
        """Generate an OVAL feed from local GLSA XML files."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Generating OVAL feed...", total=None)
            output = glsa_to_oval.generate_oval(
                data_dir=data_dir,
                output_file=output_file,
                offline=offline,
                cache_path=cache_path,
            )
            progress.remove_task(task)
        table = Table(title="OVAL Generation")
        table.add_column("Output", style="cyan")
        table.add_column("Status", style="magenta")
        table.add_row(output, "Complete")
        console.print(table)
        return output

    def run(
        self,
        data_dir: str = DEFAULT_DATA_DIR,
        output_file: Optional[str] = None,
        no_sync: bool = False,
        offline: bool = False,
        cache_path: str = "./cve_cache.json",
        source: str = "git",
    ) -> str:
        """Sync GLSAs when requested, then generate an OVAL feed."""
        if not no_sync and not offline:
            self.sync(data_dir, source)
        return self.generate(
            data_dir=data_dir,
            output_file=output_file,
            offline=offline,
            cache_path=cache_path,
        )


def main() -> None:
    fire.Fire(ToolCLI)


if __name__ == "__main__":
    main()
