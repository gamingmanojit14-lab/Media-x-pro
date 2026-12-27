"""
MediaX Embedded CPython Downloader Engine (Chaquopy).

Executes genuine yt-dlp, yt-dlp-ejs, gallery-dl, streamlink, you-get,
QuickJS challenge runtime, and native FFmpeg/FFprobe binaries directly inside
Android's app-private sandbox with zero Termux dependency.

Security rules:
- Never disables TLS / certificate verification.
- Configures certifi CA bundle via SSL_CERT_FILE when available.
- Never fabricates PO tokens, cookies, or fake success statuses.
"""

import json
import os
import re
import subprocess
import sys
import traceback

try:
    import certifi
    os.environ.setdefault("SSL_CERT_FILE", certifi.where())
except Exception:
    pass


def _probe_import(module_name, version_attr="__version__"):
    try:
        mod = __import__(module_name, fromlist=["*"])
        ver = getattr(mod, version_attr, None)
        if module_name == "yt_dlp" and hasattr(mod, "version"):
            ver = getattr(mod.version, "__version__", ver)
        if module_name == "you_get" and not ver:
            try:
                from you_get import version as yg_ver
                ver = getattr(yg_ver, "__version__", None)
            except Exception:
                ver = "installed"
        if module_name == "Cryptodome" and not ver:
            ver = getattr(mod, "version_info", "installed")
            if isinstance(ver, (tuple, list)):
                ver = ".".join(str(x) for x in ver)
        return {"ok": True, "version": str(ver or "installed"), "error": None}
    except Exception as exc:
        return {"ok": False, "version": None, "error": f"{type(exc).__name__}: {exc}"}


def _probe_binary(binary_path, args, ld_library_path=None):
    if not binary_path:
        return {"ok": False, "version": None, "path": None, "error": "Binary path not provided"}
    if not os.path.exists(binary_path):
        return {"ok": False, "version": None, "path": binary_path, "error": "File does not exist"}
    if not os.access(binary_path, os.X_OK):
        return {"ok": False, "version": None, "path": binary_path, "error": "File is not executable"}
    try:
        env = os.environ.copy()
        if ld_library_path:
            existing = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{ld_library_path}:{existing}" if existing else ld_library_path
        proc = subprocess.run(
            [binary_path] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
            env=env,
        )
        out = (proc.stdout or b"").decode("utf-8", errors="replace").strip()
        err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        combined = (out or err).splitlines()
        first_line = combined[0][:160] if combined else f"exit={proc.returncode}"
        return {
            "ok": proc.returncode == 0,
            "version": first_line,
            "path": binary_path,
            "exit_code": proc.returncode,
            "error": None if proc.returncode == 0 else (err[:240] or out[:240] or f"exit={proc.returncode}"),
        }
    except Exception as exc:
        return {"ok": False, "version": None, "path": binary_path, "error": f"{type(exc).__name__}: {exc}"}


def get_ytdlp_version():
    import yt_dlp
    return str(yt_dlp.version.__version__)


def probe_runtime(ffmpeg_path=None, ffprobe_path=None, quickjs_path=None, ld_library_path=None):
    """
    Executes real imports and real binary checks inside the installed APK.
    Never returns a mocked/manifest-only success state.
    """
    qjs_res = (
        _probe_binary(quickjs_path, ["-e", "print(1+1)"], ld_library_path)
        if quickjs_path
        else {"ok": False, "version": None, "path": None, "error": "QuickJS binary path not provided"}
    )
    if not qjs_res.get("ok") and quickjs_path and os.path.exists(quickjs_path):
        alt = _probe_binary(quickjs_path, ["--eval", "print(1+1)"], ld_library_path)
        if alt.get("ok"):
            qjs_res = alt
    result = {
        "python": {
            "ok": True,
            "version": sys.version.split()[0],
            "executable": sys.executable,
            "platform": sys.platform,
        },
        "packages": {
            "yt_dlp": _probe_import("yt_dlp"),
            "yt_dlp_ejs": _probe_import("yt_dlp_ejs"),
            "gallery_dl": _probe_import("gallery_dl"),
            "streamlink": _probe_import("streamlink"),
            "you_get": _probe_import("you_get"),
            "certifi": _probe_import("certifi"),
            "mutagen": _probe_import("mutagen"),
            "Cryptodome": _probe_import("Cryptodome"),
            "urllib3": _probe_import("urllib3"),
            "websockets": _probe_import("websockets"),
        },
        "binaries": {
            "ffmpeg": _probe_binary(ffmpeg_path, ["-version"], ld_library_path),
            "ffprobe": _probe_binary(ffprobe_path, ["-version"], ld_library_path),
            "quickjs": qjs_res,
        },
    }
    return json.dumps(result)


def _extract_http_status(msg):
    if not msg:
        return None
    m = re.search(r"HTTP Error\s+(\d{3})", msg, re.IGNORECASE)
    if m:
        return int(m.group(1))
    m2 = re.search(r"\b(403|404|410|429|500|502|503)\b", msg)
    if m2:
        return int(m2.group(1))
    return None


def _base_ytdlp_opts(ffmpeg_path=None, quickjs_path=None, cookies_file=None, ld_library_path=None):
    if ld_library_path:
        existing = os.environ.get("LD_LIBRARY_PATH", "")
        if ld_library_path not in existing.split(":"):
            os.environ["LD_LIBRARY_PATH"] = f"{ld_library_path}:{existing}" if existing else ld_library_path
    opts = {
        "quiet": True,
        "no_warnings": True,
        "no_color": True,
        "nocheckcertificate": False,  # Always enforce TLS verification
        "socket_timeout": 20,
        "retries": 3,
        "fragment_retries": 3,
        "continuedl": True,
    }
    if ffmpeg_path and os.path.exists(ffmpeg_path):
        opts["ffmpeg_location"] = ffmpeg_path
    if quickjs_path and os.path.exists(quickjs_path):
        opts["js_runtimes"] = {"quickjs": {"path": quickjs_path}}
    if cookies_file and os.path.exists(cookies_file) and os.path.getsize(cookies_file) > 0:
        opts["cookiefile"] = cookies_file
    return opts


def _build_format_label(fmt):
    height = fmt.get("height") or 0
    fps = fmt.get("fps")
    vcodec = fmt.get("vcodec") or "none"
    acodec = fmt.get("acodec") or "none"
    ext = (fmt.get("ext") or "mp4").upper()
    if vcodec == "none" and acodec != "none":
        abr = int(fmt.get("abr") or 0)
        return f"Audio Only ({ext}{f' {abr}k' if abr > 0 else ''})"
    tier = (
        "4K UHD" if height >= 2160 else
        "1440p QHD" if height >= 1440 else
        "1080p Full HD" if height >= 1080 else
        "720p HD" if height >= 720 else
        "480p SD" if height >= 480 else
        f"{height}p" if height > 0 else
        fmt.get("format_note") or "Original"
    )
    fps_suffix = f" {int(round(fps))}fps" if fps and fps > 35 else ""
    merged = " + Audio" if (vcodec != "none" and acodec == "none") else ""
    return f"{tier}{fps_suffix} ({ext}{merged})"


def extract_media(url, ffmpeg_path=None, quickjs_path=None, cookies_file=None, ld_library_path=None):
    """
    Runs real yt-dlp extraction (metadata + all available formats from 144p to 4K + audio).
    Returns JSON dict with ok=True or structured error diagnostics.
    """
    try:
        import yt_dlp
    except Exception as exc:
        return json.dumps({
            "ok": False,
            "stage": "Import yt_dlp",
            "extractor": "yt_dlp",
            "engine_version": "unavailable",
            "http_status": None,
            "error": f"Failed to import yt_dlp: {exc}",
        })

    opts = _base_ytdlp_opts(ffmpeg_path, quickjs_path, cookies_file, ld_library_path)
    opts["skip_download"] = True
    opts["extract_flat"] = False

    engine_ver = str(yt_dlp.version.__version__)
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(url, download=False)
            if not info:
                return json.dumps({
                    "ok": False,
                    "stage": "Metadata Extraction",
                    "extractor": "yt_dlp",
                    "engine_version": engine_ver,
                    "http_status": None,
                    "error": "yt-dlp returned empty metadata for this URL.",
                })

            is_playlist = info.get("_type") == "playlist" and bool(info.get("entries"))
            playlist_count = 0
            target = info
            if is_playlist:
                entries = [e for e in info.get("entries", []) if e]
                playlist_count = len(entries)
                if not entries:
                    return json.dumps({
                        "ok": False,
                        "stage": "Playlist Extraction",
                        "extractor": info.get("extractor") or "yt_dlp",
                        "engine_version": engine_ver,
                        "http_status": None,
                        "error": "Playlist contains no accessible entries.",
                    })
                target = entries[0]

            raw_formats = target.get("formats") or []
            has_ffmpeg = bool(ffmpeg_path and os.path.exists(ffmpeg_path))
            formatted = []
            seen_heights = set()

            video_only_or_muxed = [
                f for f in raw_formats
                if f.get("vcodec") and f.get("vcodec") != "none" and f.get("url")
            ]
            video_only_or_muxed.sort(
                key=lambda f: (
                    f.get("height") or 0,
                    1 if (f.get("acodec") and f.get("acodec") != "none") else 0,
                    f.get("tbr") or 0,
                ),
                reverse=True,
            )

            for f in video_only_or_muxed:
                h = int(f.get("height") or 0)
                w = int(f.get("width") or 0)
                key = (h, f.get("ext") or "mp4", bool(f.get("acodec") and f.get("acodec") != "none"))
                if h > 0 and (h in seen_heights and len([x for x in formatted if x["height_px"] == h]) >= 2):
                    continue
                if key in seen_heights:
                    continue
                seen_heights.add(h)
                seen_heights.add(key)

                fid = str(f.get("format_id") or "")
                needs_merge = (not f.get("acodec") or f.get("acodec") == "none") and has_ffmpeg
                selector = f"{fid}+bestaudio/best" if needs_merge else fid
                size_bytes = f.get("filesize") or f.get("filesize_approx")
                tbr = f.get("tbr")
                duration_sec = target.get("duration")
                if not size_bytes and tbr and duration_sec:
                    size_bytes = int((float(tbr) * 1000.0 / 8.0) * float(duration_sec))

                formatted.append({
                    "id": selector,
                    "label": _build_format_label(f),
                    "resolution": f"{w}×{h}" if (w > 0 and h > 0) else (f"{h}p" if h > 0 else "Auto"),
                    "height_px": h,
                    "width_px": w,
                    "container": "MP4" if needs_merge else (f.get("ext") or "mp4").upper(),
                    "codecs": f"{f.get('vcodec') or ''}/{f.get('acodec') or 'none'}",
                    "bitrate_bps": int(float(tbr) * 1000.0) if tbr else None,
                    "estimated_size_bytes": int(size_bytes) if size_bytes else None,
                    "frame_rate": float(f["fps"]) if f.get("fps") else None,
                    "is_audio_only": False,
                    "download_url": f.get("url") or url,
                    "protocol": f.get("protocol") or "https",
                    "needs_merge": needs_merge,
                    "source_tag": "yt-dlp + FFmpeg merge" if needs_merge else "yt-dlp direct",
                })

            audio_formats = [
                f for f in raw_formats
                if (not f.get("vcodec") or f.get("vcodec") == "none")
                and f.get("acodec") and f.get("acodec") != "none"
                and f.get("url")
            ]
            audio_formats.sort(key=lambda f: f.get("abr") or f.get("tbr") or 0, reverse=True)
            if audio_formats:
                af = audio_formats[0]
                asize = af.get("filesize") or af.get("filesize_approx")
                formatted.append({
                    "id": str(af.get("format_id") or "bestaudio"),
                    "label": _build_format_label(af),
                    "resolution": "Audio Only",
                    "height_px": -1,
                    "width_px": 0,
                    "container": (af.get("ext") or "m4a").upper(),
                    "codecs": str(af.get("acodec") or "audio"),
                    "bitrate_bps": int(float(af.get("abr") or 128) * 1000.0),
                    "estimated_size_bytes": int(asize) if asize else None,
                    "frame_rate": None,
                    "is_audio_only": True,
                    "download_url": af.get("url") or url,
                    "protocol": af.get("protocol") or "https",
                    "needs_merge": False,
                    "source_tag": "yt-dlp audio",
                })

            subs = list((target.get("subtitles") or {}).keys())[:10]
            duration_ms = int(float(target["duration"]) * 1000) if target.get("duration") else None

            return json.dumps({
                "ok": True,
                "source_url": url,
                "title": target.get("title") or info.get("title") or "Untitled Media",
                "site_name": target.get("extractor_key") or target.get("extractor") or "yt-dlp",
                "extractor": target.get("extractor") or info.get("extractor") or "yt-dlp",
                "engine_version": engine_ver,
                "description": (target.get("description") or "")[:300],
                "thumbnail_url": target.get("thumbnail"),
                "duration_ms": duration_ms,
                "uploader": target.get("uploader") or target.get("channel") or "",
                "is_playlist": is_playlist,
                "playlist_count": playlist_count,
                "subtitles": subs,
                "formats": formatted,
            })
    except Exception as exc:
        msg = str(exc)
        return json.dumps({
            "ok": False,
            "stage": "Metadata Extraction",
            "extractor": "yt_dlp",
            "engine_version": engine_ver,
            "http_status": _extract_http_status(msg),
            "error": msg[:600],
            "traceback": traceback.format_exc()[-500:],
        })


def download_media(
    url,
    format_selector,
    output_dir,
    safe_title,
    ffmpeg_path=None,
    quickjs_path=None,
    cookies_file=None,
    progress_callback=None,
    ld_library_path=None,
):
    """
    Executes a real yt-dlp download with resume support, FFmpeg audio+video merging,
    and live progress callbacks into Kotlin.
    """
    import yt_dlp

    os.makedirs(output_dir, exist_ok=True)
    saved_paths = []

    def _hook(d):
        status = d.get("status")
        if status == "finished":
            fn = d.get("filename")
            if fn:
                saved_paths.append(fn)
        if progress_callback is not None:
            try:
                downloaded = int(d.get("downloaded_bytes") or 0)
                total = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
                speed = int(d.get("speed") or 0)
                eta = int(d.get("eta") or -1)
                progress_callback.onProgress(str(status or "downloading"), downloaded, total, speed, eta)
            except Exception:
                pass

    opts = _base_ytdlp_opts(ffmpeg_path, quickjs_path, cookies_file, ld_library_path)
    opts["format"] = format_selector or "bestvideo+bestaudio/best"
    opts["outtmpl"] = os.path.join(output_dir, f"{safe_title}_%(id)s.%(ext)s")
    opts["progress_hooks"] = [_hook]
    opts["noplaylist"] = True
    if ffmpeg_path and os.path.exists(ffmpeg_path) and "+" in (format_selector or ""):
        opts["merge_output_format"] = "mp4"

    engine_ver = str(yt_dlp.version.__version__)
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(url, download=True)
            final_path = None
            requested = info.get("requested_downloads") or []
            if requested and requested[0].get("filepath"):
                final_path = requested[0]["filepath"]
            if not final_path and saved_paths:
                final_path = saved_paths[-1]
            if not final_path:
                final_path = ydl.prepare_filename(info)

            if not final_path or not os.path.exists(final_path):
                return json.dumps({
                    "ok": False,
                    "stage": "Verify Saved Media",
                    "engine_version": engine_ver,
                    "http_status": None,
                    "error": f"Download finished but output file was not found: {final_path}",
                })

            return json.dumps({
                "ok": True,
                "file_path": final_path,
                "size_bytes": os.path.getsize(final_path),
                "engine_version": engine_ver,
                "extractor": info.get("extractor") or "yt-dlp",
            })
    except Exception as exc:
        msg = str(exc)
        return json.dumps({
            "ok": False,
            "stage": "Media Download",
            "engine_version": engine_ver,
            "http_status": _extract_http_status(msg),
            "error": msg[:600],
        })
