# Copyright 2026 wabdd contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import webbrowser

import click

from ..web.server import make_server


@click.command(name="ui")
@click.option("--port", default=8765, show_default=True, help="Port on 127.0.0.1 (the next free one is used if taken).")
@click.option("--no-browser", is_flag=True, help="Don't open the browser; just print the link.")
def ui(port: int, no_browser: bool):
    """Open the step-by-step web app in your browser (runs only on this computer)."""
    server = make_server(port)
    url = server.launch_url
    click.echo("wabdd is running at http://127.0.0.1:%d (only this computer can reach it)." % server.port)
    click.echo("If the browser doesn't open, paste this private link into it:")
    click.echo(f"  {url}")
    click.echo("Press Ctrl+C here, or Quit in the app, to stop.")
    if not no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.session.stopping.set()
        server.session.stop_job()
        server.server_close()
    click.echo("wabdd stopped.")
