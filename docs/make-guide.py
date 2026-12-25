"""Makes User-Guide.html, one file with its pictures inside, from USER-GUIDE.md. Needs: pip install markdown"""
import base64, pathlib, re
import markdown
here = pathlib.Path(__file__).parent
body = markdown.markdown((here / "USER-GUIDE.md").read_text("utf-8"), extensions=["tables", "sane_lists", "toc"], extension_configs={"toc": {"toc_depth": "2"}})
body = re.sub(r'src="images/([\w.-]+)"', lambda m: 'src="data:image/png;base64,' + base64.b64encode((here / "images" / m[1]).read_bytes()).decode() + '"', body)
links = "".join(f'<a href="#{i}">{t}</a>' for i, t in re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', body))
css = "body{font:16px/1.6 'Segoe UI',system-ui,sans-serif;color:#1a1a1a;background:#fff;margin:0}main{max-width:900px;margin:0 auto;padding:32px 28px 80px}nav{display:flex;flex-wrap:wrap;gap:6px 18px;margin:18px 0 28px;padding:14px 18px;background:#f3f3f3;border-radius:0;font-size:15px}a{color:#a3262c}h1{font-size:32px;line-height:1.2;margin:0 0 12px}h2{font-size:23px;margin:44px 0 12px;padding-top:18px;border-top:1px solid #dedede}h3{font-size:18px;margin:28px 0 8px}img{width:100%;border-radius:0;margin:6px 0 10px;display:block}table{border-collapse:collapse;width:100%;margin:10px 0 18px;font-size:15px}th{text-align:left;background:#f0f0f0}th,td{border:1px solid #d6d6d6;padding:7px 10px;vertical-align:top;overflow-wrap:anywhere}code{font-family:Consolas,monospace;font-size:.92em;background:#f2f2f2;padding:1px 5px;border-radius:0}"
html = f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>EvTrace user guide</title><style>{css}</style></head><body><main>{body.replace("</h1>", "</h1><nav>" + links + "</nav>", 1)}</main></body></html>\n'
(here / "User-Guide.html").write_text(html, "utf-8", newline="\n")
