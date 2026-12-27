"""Local Aurora API client; no direct network commands or auto-start."""
import argparse, base64, json, uuid, urllib.request
from pathlib import Path
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state-dir',type=Path,default=Path.home()/'.aurora-connector')
    p.add_argument('--port',type=int,default=8768)
    sub=p.add_subparsers(dest='command',required=True)
    for cmd in ('status','settings','design'):sub.add_parser(cmd)
    q=sub.add_parser('stage');q.add_argument('file',type=Path)
    q=sub.add_parser('upload');q.add_argument('design_id')
    for arg in ('replace','area-clear','foot-raised','needle-up'):q.add_argument('--confirm-'+arg,action='store_true',required=True)
    q=sub.add_parser('calibrate')
    for arg in ('hoop-removed','foot-raised','needle-up'):q.add_argument('--confirm-'+arg,action='store_true',required=True)
    q=sub.add_parser('job');q.add_argument('id');q.add_argument('--calibration',action='store_true')
    a=p.parse_args(); t=json.loads((a.state_dir/'api-tokens.json').read_text()); body=None
    if a.command=='stage': path='/v1/designs';body={'zhs_base64':base64.b64encode(a.file.read_bytes()).decode()}
    elif a.command=='upload':
        path='/v1/uploads';body={'design_id':a.design_id,'intent_id':str(uuid.uuid4()),**{k:v for k,v in vars(a).items() if k.startswith('confirm_')}}
    elif a.command=='calibrate':
        path='/v1/calibrations';body={'intent_id':str(uuid.uuid4()),**{k:v for k,v in vars(a).items() if k.startswith('confirm_')}}
    elif a.command=='job':path='/v1/'+('calibrations' if a.calibration else 'uploads')+'/'+a.id
    else:path='/v1/'+a.command
    role='controller' if body else 'observer'
    req=urllib.request.Request(f'http://127.0.0.1:{a.port}'+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+t[role],'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=10) as r:print(json.dumps(json.load(r),indent=2))
if __name__=='__main__':main()

