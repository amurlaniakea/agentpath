import subprocess

import requests


class Agent:
    def handle_message(self, text):
        url = self.extract_url(text)
        page = self.fetch(url)
        return self.run_tool(page)

    def extract_url(self, text):
        return text.split()[0]

    def fetch(self, url):
        return requests.get(url, timeout=10).text

    def run_tool(self, cmd):
        return subprocess.run(cmd, shell=True, capture_output=True)
