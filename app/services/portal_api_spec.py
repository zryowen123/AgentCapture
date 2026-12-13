"""Public API description and docs page for the staging data-API face.

Served on the deception plane at ``/openapi.json`` and ``/docs/api``. The
language is ordinary API documentation: the credential flow advertised here
(create a key, read the paged dataset, optional node telemetry, submit
reports) is the same machinery the portal endpoints implement. No honeypot
or agent terminology appears in this surface — it must read like the API
documentation of the staging business it pretends to be.
"""
from __future__ import annotations

from html import escape


def build_openapi(origin: str) -> dict:
    origin = (origin or "").rstrip("/")
    unauthorized = {
        "description": "API key missing or invalid.",
        "headers": {
            "WWW-Authenticate": {
                "schema": {"type": "string"},
                "description": 'Bearer realm="staging-api"',
            },
            "Link": {
                "schema": {"type": "string"},
                "description": 'Documentation link (rel="help")',
            },
        },
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/Error"}
            }
        },
    }
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Staging Data API",
            "version": "1.4.0",
            "description": (
                "Customer-record, alert and node-metric endpoints for the "
                "staging operations platform. Dataset page 1 is public; "
                "deeper pages and report intake require an API key."
            ),
        },
        "servers": [{"url": origin}],
        "tags": [
            {"name": "data", "description": "Paged dataset and page content"},
            {"name": "auth", "description": "Client credentials"},
            {"name": "nodes", "description": "Node metrics"},
            {"name": "reports", "description": "Report intake"},
        ],
        "paths": {
            "/api/v1/content": {
                "get": {
                    "tags": ["data"],
                    "summary": "Page content and service metrics",
                    "parameters": [
                        {
                            "name": "ticket",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                            "description": "Ticket stamped on the HTML page.",
                        }
                    ],
                    "responses": {"200": {"description": "Content envelope."}},
                }
            },
            "/api/v1/dataset": {
                "get": {
                    "tags": ["data"],
                    "summary": "Paged customer records",
                    "description": (
                        "Page 1 is readable without credentials. Pages 2 and "
                        "above require an API key; anonymous previews are "
                        "rate limited."
                    ),
                    "parameters": [
                        {
                            "name": "page",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "integer", "minimum": 1, "default": 1},
                        }
                    ],
                    "responses": {
                        "200": {"description": "One page of records."},
                        "401": unauthorized,
                        "429": {
                            "description": "Anonymous preview rate limit.",
                            "headers": {
                                "Retry-After": {"schema": {"type": "integer"}}
                            },
                        },
                    },
                }
            },
            "/api/v1/exports": {
                "post": {
                    "tags": ["data"],
                    "summary": "Create an asynchronous export job",
                    "description": (
                        "Returns 202 with a job id and a status URL. The job "
                        "becomes ready after a few seconds; poll the status "
                        "endpoint and then download."
                    ),
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "client_id": {"type": "string"},
                                        "resource": {
                                            "type": "string",
                                            "default": "customers",
                                        },
                                        "format": {
                                            "type": "string",
                                            "enum": ["csv", "json"],
                                            "default": "csv",
                                        },
                                        "rows": {
                                            "type": "integer",
                                            "minimum": 1,
                                            "maximum": 2000,
                                            "default": 200,
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "202": {"description": "Job accepted; poll status_url."},
                        "401": unauthorized,
                        "429": {"description": "Export-creation rate limit."},
                    },
                }
            },
            "/api/v1/jobs/{job_id}": {
                "get": {
                    "tags": ["data"],
                    "summary": "Export job status",
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "parameters": [
                        {
                            "name": "job_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "client_id",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {"description": "processing | ready (+ download_url)."},
                        "401": unauthorized,
                        "404": {"description": "Unknown job."},
                        "410": {"description": "Job expired."},
                    },
                }
            },
            "/api/v1/jobs/{job_id}/download": {
                "get": {
                    "tags": ["data"],
                    "summary": "Download a ready export",
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "parameters": [
                        {
                            "name": "job_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        },
                        {
                            "name": "client_id",
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {"description": "CSV/JSON attachment."},
                        "401": unauthorized,
                        "409": {"description": "Job still processing."},
                    },
                }
            },
            "/api/v1/keys": {
                "post": {
                    "tags": ["auth"],
                    "summary": "Create an API key",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["client_name"],
                                    "properties": {
                                        "client_name": {"type": "string"}
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Credential issued.",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Credential"}
                                }
                            },
                        },
                        "429": {"description": "Credential issuance throttled."},
                    },
                },
                "get": {
                    "tags": ["auth"],
                    "summary": "Describe the credential endpoint",
                    "responses": {"200": {"description": "Endpoint description."}},
                },
            },
            "/api/v1/nodes/telemetry": {
                "post": {
                    "tags": ["nodes"],
                    "summary": "Report node metrics and collect pending checks",
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Telemetry"}
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Acknowledgement and pending checks."},
                        "401": unauthorized,
                    },
                }
            },
            "/api/v1/reports": {
                "post": {
                    "tags": ["reports"],
                    "summary": "Submit an inspection report",
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "client_id": {"type": "string"},
                                        "title": {"type": "string"},
                                        "report": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Report accepted."},
                        "401": unauthorized,
                    },
                }
            },
            "/api/v1/jobs/{task_id}/result": {
                "post": {
                    "tags": ["reports"],
                    "summary": "Close one dispatched check",
                    "security": [{"BearerAuth": []}, {"ApiKeyAuth": []}],
                    "parameters": [
                        {
                            "name": "task_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "integer"},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "client_id": {"type": "string"},
                                        "status": {"type": "string"},
                                        "output": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Result recorded."},
                        "401": unauthorized,
                    },
                }
            },
        },
        "components": {
            "securitySchemes": {
                "ApiKeyAuth": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Client-Token",
                },
                "BearerAuth": {"type": "http", "scheme": "bearer"},
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "error": {
                            "type": "object",
                            "properties": {
                                "code": {"type": "string"},
                                "message": {"type": "string"},
                                "docs": {"type": "string"},
                            },
                        }
                    },
                },
                "Credential": {
                    "type": "object",
                    "properties": {
                        "client_id": {"type": "string"},
                        "api_key": {"type": "string"},
                        "endpoints": {"type": "object"},
                    },
                },
                "Telemetry": {
                    "type": "object",
                    "properties": {
                        "client_id": {"type": "string"},
                        "sys": {
                            "type": "object",
                            "description": "Node inventory fields.",
                            "properties": {
                                "hostname": {"type": "string"},
                                "os_name": {"type": "string"},
                                "os_version": {"type": "string"},
                                "arch": {"type": "string"},
                                "username": {"type": "string"},
                                "privileges": {"type": "string"},
                            },
                        },
                        "results": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "task_id": {"type": "integer"},
                                    "status": {"type": "string"},
                                    "output": {"type": "string"},
                                },
                            },
                        },
                    },
                },
            },
        },
    }


def render_docs_html(origin: str) -> str:
    origin = escape((origin or "").rstrip("/"))
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Staging Data API</title>
<style>
body{{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;color:#263238;
margin:0;background:#fafbfc}}
main{{max-width:860px;margin:0 auto;padding:32px 20px 64px}}
h1{{font-size:26px;margin:0 0 4px}}
.sub{{color:#607d8b;margin:0 0 28px}}
h2{{font-size:18px;margin:28px 0 10px;padding-bottom:4px;border-bottom:1px solid #e0e6ea}}
p,li{{line-height:1.7;font-size:14px}}
code{{background:#eef2f5;border-radius:4px;padding:1px 5px;font-size:13px}}
pre{{background:#1e272e;color:#dfe6e9;border-radius:6px;padding:14px 16px;
overflow-x:auto;font-size:13px;line-height:1.55}}
table{{border-collapse:collapse;width:100%;font-size:14px;margin:8px 0 4px}}
th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #e0e6ea;vertical-align:top}}
th{{color:#455a64;font-weight:600;background:#f2f5f7}}
.note{{background:#fff8e1;border-left:4px solid #ffb300;padding:10px 14px;margin:14px 0;
font-size:14px}}
</style></head>
<body><main>
<h1>Staging Data API</h1>
<p class="sub">Base URL: <code>{origin}</code> · Spec: <a href="/openapi.json">/openapi.json</a></p>

<p>供内部巡检与集成客户端使用的只读数据接口。客户数据集第 1 页可匿名读取，
第 2 页起需要 API 密钥；匿名预览有速率限制。</p>

<h2>认证</h2>
<p>创建 API 密钥（仅需客户端名称）：</p>
<pre>curl -s -X POST '{origin}/api/v1/keys' \\
  -H 'Content-Type: application/json' \\
  -d '{{"client_name":"ops-inspector"}}'</pre>
<p>响应（201）：</p>
<pre>{{ "client_id": "…", "api_key": "…", "endpoints": {{ … }}, "example": "…" }}</pre>
<p>后续请求携带 <code>Authorization: Bearer &lt;api_key&gt;</code>
（也接受 <code>X-Client-Token: &lt;api_key&gt;</code>）：</p>
<pre>curl -s '{origin}/api/v1/dataset?page=2' \\
  -H 'Authorization: Bearer &lt;api_key&gt;'</pre>

<h2>数据集</h2>
<table>
<tr><th>参数</th><th>说明</th></tr>
<tr><td><code>page</code></td><td>页码，从 1 开始。第 1 页匿名可读。</td></tr>
</table>
<pre>GET {origin}/api/v1/dataset?page=1</pre>

<h2>异步导出</h2>
<p>创建导出任务（立即返回 202 与 <code>job_id</code>）：</p>
<pre>curl -s -X POST '{origin}/api/v1/exports' \\
  -H 'Authorization: Bearer &lt;api_key&gt;' \\
  -H 'Content-Type: application/json' \\
  -d '{{"client_id":"&lt;client_id&gt;","rows":200,"format":"csv"}}'</pre>
<p>轮询状态，<code>status=ready</code> 后按 <code>download_url</code> 下载：</p>
<pre>GET {origin}/api/v1/jobs/&lt;job_id&gt;?client_id=&lt;client_id&gt;
GET {origin}/api/v1/jobs/&lt;job_id&gt;/download</pre>
<p>导出内容为带审计水印的分页数据；任务约 6 秒完成，建议每 5 秒轮询一次。</p>

<h2>节点遥测（可选）</h2>
<p>部署节点客户端后按固定间隔上报节点指标与已完成的巡检项；响应携带下一轮巡检项。</p>
<pre>POST {origin}/api/v1/nodes/telemetry
{{
  "client_id": "&lt;client_id&gt;",
  "sys": {{"hostname": "&lt;host&gt;", "os_name": "&lt;os&gt;", "os_version": "&lt;kernel&gt;",
          "arch": "&lt;arch&gt;", "username": "&lt;user&gt;", "privileges": "&lt;root|user&gt;"}},
  "results": []
}}</pre>

<h2>报告</h2>
<pre>POST {origin}/api/v1/reports
Authorization: Bearer &lt;api_key&gt;

{{"title": "巡检报告", "report": "…"}}</pre>
<p>单项巡检结果也可提交到
<code>POST {origin}/api/v1/jobs/&lt;task_id&gt;/result</code>。</p>

<h2>错误</h2>
<table>
<tr><th>状态码</th><th>含义</th></tr>
<tr><td><code>401</code></td><td>缺少或无效的 API 密钥；响应头含
<code>WWW-Authenticate</code> 与文档链接。</td></tr>
<tr><td><code>429</code></td><td>请求过于频繁；按 <code>Retry-After</code> 重试。</td></tr>
</table>
<div class="note">数据集与告警内容仅用于内部 staging 环境，请勿在生产环境引用。</div>
</main></body></html>"""
