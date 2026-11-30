"""Read an image's filesystem metadata straight from a registry, no Docker daemon.

Only what the configuration baseline needs is kept: the contents of a few small
config files and the mode bits of every path. Layers apply in order, with OCI
whiteouts removing paths from earlier layers.
"""

import io
import json
import tarfile
import urllib.request
from dataclasses import dataclass, field

WANTED_FILES = {
    "etc/login.defs", "etc/passwd", "etc/shadow", "etc/group",
    "etc/ssh/sshd_config", "etc/os-release",
}
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


@dataclass
class ImageFS:
    ref: str
    digest: str = ""
    files: dict[str, str] = field(default_factory=dict)  # path -> text
    modes: dict[str, int] = field(default_factory=dict)  # path -> st_mode bits (files only)


def _split(ref: str) -> tuple[str, str]:
    name, _, tag = ref.partition(":")
    if "/" not in name:
        name = f"library/{name}"
    return name, tag or "latest"


def _get(url: str, token: str, accept: str = ACCEPT):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": accept})
    return urllib.request.urlopen(req, timeout=60)


def _manifest(name: str, tag: str, token: str) -> tuple[dict, str]:
    with _get(f"https://registry-1.docker.io/v2/{name}/manifests/{tag}", token) as r:
        body, digest = json.load(r), r.headers.get("Docker-Content-Digest", "")
    if "manifests" in body:  # multi-arch index: pick linux/amd64
        entry = next(m for m in body["manifests"]
                     if m.get("platform", {}).get("os") == "linux"
                     and m.get("platform", {}).get("architecture") == "amd64")
        with _get(f"https://registry-1.docker.io/v2/{name}/manifests/{entry['digest']}", token) as r:
            body = json.load(r)
    return body, digest


def pull(ref: str) -> ImageFS:
    name, tag = _split(ref)
    token_url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{name}:pull"
    with urllib.request.urlopen(token_url, timeout=30) as r:
        token = json.load(r)["token"]
    manifest, digest = _manifest(name, tag, token)
    fs = ImageFS(ref=ref, digest=digest)
    for layer in manifest["layers"]:
        with _get(f"https://registry-1.docker.io/v2/{name}/blobs/{layer['digest']}", token, "*/*") as r:
            blob = r.read()
        _apply_layer(fs, blob)
    return fs


def _apply_layer(fs: ImageFS, blob: bytes) -> None:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
        for member in tar:
            path = member.name.lstrip("./")
            base = path.rsplit("/", 1)[-1]
            if base == ".wh..wh..opq":  # opaque dir: drop everything below it from earlier layers
                prefix = path.rsplit("/", 1)[0] + "/"
                for d in (fs.files, fs.modes):
                    for k in [k for k in d if k.startswith(prefix)]:
                        del d[k]
                continue
            if base.startswith(".wh."):
                gone = path[: -len(base)] + base[4:]
                for d in (fs.files, fs.modes):
                    d.pop(gone, None)
                    for k in [k for k in d if k.startswith(gone + "/")]:
                        del d[k]
                continue
            if member.isfile():
                fs.modes[path] = member.mode
                if path in WANTED_FILES:
                    data = tar.extractfile(member)
                    fs.files[path] = data.read().decode("utf-8", "replace") if data else ""
            elif member.isdir():
                fs.modes[path + "/"] = member.mode
