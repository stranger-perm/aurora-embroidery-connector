"""Optional local MCP bridge. Requires the standalone server and mcp package."""
import base64,json,os,uuid,urllib.request
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

mcp=FastMCP("Aurora Embroidery Connector",instructions="Read status freely. Never infer physical confirmation. Never start sewing; operator starts manually. Use upload/calibration only under direct operator supervision.")
def call(path,body=None):
    state=Path(os.environ.get("AURORA_STATE_DIR",str(Path.home()/".aurora-connector")))
    port=int(os.environ.get("AURORA_API_PORT","8768"))
    tokens=json.loads((state/"api-tokens.json").read_text())
    req=urllib.request.Request(f"http://127.0.0.1:{port}"+path,data=None if body is None else json.dumps(body).encode(),headers={"Authorization":"Bearer "+tokens["controller" if body is not None else "observer"],"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=10) as r:return json.load(r)
READ=ToolAnnotations(readOnlyHint=True,destructiveHint=False,openWorldHint=False,idempotentHint=True)
WRITE=ToolAnnotations(readOnlyHint=False,destructiveHint=True,openWorldHint=False,idempotentHint=False)
@mcp.tool(annotations=READ)
def aurora_status()->dict:
    """Read verified connection and recent machine state; no motion."""
    return call("/v1/status")
@mcp.tool(annotations=READ)
def aurora_settings()->dict:
    """Return last acknowledged settings, not guaranteed live readback."""
    return call("/v1/settings")
@mcp.tool(annotations=READ)
def aurora_job(job_id:str,calibration:bool=False)->dict:
    """Poll an existing job. No movement."""
    return call("/v1/"+("calibrations" if calibration else "uploads")+"/"+str(uuid.UUID(job_id)).replace("-",""))
@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False,destructiveHint=False,openWorldHint=False,idempotentHint=True))
def aurora_stage(path:str)->dict:
    """Stage a local ZHS file, no machine motion. Do not supply PES."""
    p=Path(path)
    if p.suffix.lower()!=".zhs" or p.stat().st_size>1048576:raise ValueError("Valid ZHS <=1 MiB required")
    return call("/v1/designs",{"zhs_base64":base64.b64encode(p.read_bytes()).decode()})
@mcp.tool(annotations=WRITE)
def aurora_calibrate(confirm_hoop_removed:bool,confirm_foot_raised:bool,confirm_needle_up:bool)->dict:
    """Requires explicit fresh operator confirmation of removed hoop, raised foot, needle top dead center and free carriage; do not call during sewing."""
    if not all(v is True for v in (confirm_hoop_removed,confirm_foot_raised,confirm_needle_up)):raise ValueError("All physical confirmations required")
    return call("/v1/calibrations",dict(intent_id=str(uuid.uuid4()),confirm_hoop_removed=True,confirm_foot_raised=True,confirm_needle_up=True))
@mcp.tool(annotations=WRITE)
def aurora_upload(design_id:str,confirm_replace:bool,confirm_area_clear:bool,confirm_foot_raised:bool,confirm_needle_up:bool)->dict:
    """Confirm machine stopped, matching hoop, replacement, free carriage, raised foot and needle at top dead center. Preparation may move the carriage. Does not start sewing."""
    if not all(v is True for v in (confirm_replace,confirm_area_clear,confirm_foot_raised,confirm_needle_up)):raise ValueError("All physical confirmations required")
    return call("/v1/uploads",dict(intent_id=str(uuid.uuid4()),design_id=design_id,confirm_replace=True,confirm_area_clear=True,confirm_foot_raised=True,confirm_needle_up=True))
if __name__=="__main__":mcp.run(transport="stdio")

