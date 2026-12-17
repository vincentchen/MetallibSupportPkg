"""
ci_info.py: Get repository information
"""

import os

from ..network import NetworkUtilities


class CIInfo:

    def __init__(self) -> None:
        repository = os.environ.get("GITHUB_REPOSITORY", "pyquick/MetallibSupportPkg")
        self._url = f"https://api.github.com/repos/{repository}/releases?per_page=100000"


    def published_releases(self) -> list[str]:
        """
        Get the published releases
        """
        headers = {}
        if "GITHUB_TOKEN" in os.environ:
            headers = {"Authorization": f"token {os.environ['GITHUB_TOKEN']}"}

        releases = NetworkUtilities().get(self._url, headers=headers)
        if releases is None:
            return []

        releases = releases.json()
        releases = [release["tag_name"] for release in releases]
        return [release.split("-")[1] for release in releases]