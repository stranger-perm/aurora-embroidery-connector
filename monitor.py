"""Passive Aurora wire observer and strict HSING12 decoder (stdlib only).

This module has no networking or command-generation code.
"""
from __future__ import annotations
from collections import Counter
import copy
from functools import reduce
import hashlib
import math
from operator import xor
import struct
from threading import RLock

MAX_FILE=1_048_576
DIR_C="client_to_machine"
DIR_M="machine_to_client"

def _u16(data,i):return struct.unpack_from("<H",data,i)[0]
def _u32(data,i):return struct.unpack_from("<I",data,i)[0]
def _i16(data,i):return struct.unpack_from("<h",data,i)[0]
def _name(data):return bytes(data).split(b"\0",1)[0]
def _signed(v):return v-256 if v>=128 else v
def _unpack(a,b):return ((a&0x55)|(b&0xaa),(b&0x55)|(a&0xaa))
def _delta(a,b,extended=False):
    x,y=map(_signed,_unpack(a,b))
    if extended:
        if abs(x)>=63:x+=1 if x>0 else -1
        if abs(y)>=63:y+=1 if y>0 else -1
    return x,-y
def _require(test,message):
    if not test:raise ValueError(message)
def _bounds(records,extended):
    x=y=0;pts=[]
    for op,a,b in records:
        if op in (1,2):
            dx,dy=_delta(a,b,extended);x+=dx;y+=dy
            if op==2:pts.append((x,y))
    _require(bool(pts),"no needle penetrations")
    xs,ys=zip(*pts)
    return (min(xs),min(ys),max(xs),max(ys))

def decode_zhs(data:bytes)->dict:
    """Strictly check actual geometry in 0.1mm units, header counts and sums.

    Only actual needle penetrations appear in the indexed runs. Jump/control
    records terminate runs. Coordinate output is mm, +Y down (canvas).
    """
    _require(114<=len(data)<=MAX_FILE and data.startswith(b"HSING12"),"bad ZHS header")
    start,palette=_u32(data,15),_u32(data,19)
    count=data[101]
    _require(count and palette==114+count*20 and palette<start<=len(data),"invalid block table")
    n=data[palette]
    _require(1<=n<=128 and palette+1+n*3+2<=start,"invalid palette")
    label_pos=palette+1+n*3
    label_len=_u16(data,label_pos)
    _require(label_pos+2+label_len<=start,"invalid label table")
    colors=["#"+data[palette+1+i*3:palette+4+i*3].hex() for i in range(n)]
    expected=[]
    for k in range(count):
        row=103+20*k
        idx=data[row];size=_u32(data,row+1)
        _require(idx<n,"invalid block palette")
        expected.append((idx,size))
    stored=_u16(data,palette-3)
    header_checksum_match=(stored==sum(data[:palette-3])%65536) if stored else None
    _require((len(data)-start)%3==0,"partial stitch record")
    records=[];group=0;checksum=0;ended=False
    for i in range(start,len(data),3):
        op,a,b=data[i:i+3]
        if op==0x10:
            _require(group==84 or ended,"unexpected record checksum")
            _require(checksum==(a|(b<<8)),"bad record checksum")
            group=checksum=0
            continue
        _require(not ended and group<84,"missing record checksum / trailing data")
        _require(op in (1,2,4,0x80),"unsupported ZHS opcode")
        if op==0x80:
            _require(a==b==0 and i+6==len(data),"bad ZHS end")
            ended=True
        records.append((op,a,b))
        group+=1;checksum=(checksum+op+a+b)%65536
    _require(ended and group==0,"truncated ZHS")
    _require(len(records)==_u32(data,7),"record count mismatch")
    # Same convention disambiguation as the installed ZigZag reader:
    # use extended long deltas only when all four header bounds confirm them.
    hdr=(_i16(data,30),-_i16(data,34),_i16(data,28),-_i16(data,36))
    normal_bounds=_bounds(records,False)
    ext_bounds=_bounds(records,True)
    extended=normal_bounds!=hdr and ext_bounds==hdr
    bounds=ext_bounds if extended else normal_bounds
    x=y=0;block=0;stitches=0;fresh=True
    blocks=[{"color":colors[i],"runs":[],"start_stitch":None,"end_stitch":None} for i,_ in expected]
    for op,a,b in records:
        if op in (1,2):
            dx,dy=_delta(a,b,extended);x+=dx;y+=dy
            if op==1:
                fresh=True
                continue
            current=blocks[block]
            if fresh:current["runs"].append([]);fresh=False
            stitches+=1
            if current["start_stitch"] is None:current["start_stitch"]=stitches
            current["end_stitch"]=stitches
            current["runs"][-1].append([x/10.,y/10.])
        elif op==4:
            block+=1
            _require(block<count and _unpack(a,b)==(expected[block][0],0),"color change mismatch")
            fresh=True
        elif op==0x80:break
    _require(block+1==count and stitches==_u32(data,11) and stitches>0,"stitch count mismatch")
    for item,(_,n_stitches) in zip(blocks,expected):
        actual=sum(len(x) for x in item["runs"])
        # Some synthetic exporters put zero in these optional count fields;
        # verify whenever provided, never use them to index geometry.
        _require(not n_stitches or n_stitches==actual,"per-block stitch count mismatch")
    # Empty blocks don't produce an indexed color segment.
    blocks=[b for b in blocks if b["start_stitch"] is not None]
    return {"sha256":hashlib.sha256(data).hexdigest(),
            "total_stitches":stitches,"hoop_mm":[_i16(data,46)/10.,_i16(data,44)/10.],
            "header_hoop_mm":[_i16(data,44)/10.,_i16(data,46)/10.],
            "bounds_mm":[v/10. for v in bounds],"blocks":blocks,
            "delta_convention":"extended" if extended else "signed",
            "header_bounds_match":bounds==hdr,"header_checksum_match":header_checksum_match}

class Monitor:
    def __init__(self):
        self._lock=RLock()
        self._transfer=None
        self._design=None
        self._design_name=None
        self._progress_name=None
        self._machine={"last_response_at":None,"status_code":None,"hoop_code":None,
                       "calibration_result":None,"selection_code":None,
                       "storage_size_bytes":None,"storage_checksum":None,
                       "storage_page":None}
        self._progress={"reported_stitch":None,"total_stitches":None,"percent":None,
                        "block_index":None,"last_update":None,"phase":"not_observed",
                        "status_code":None,"confidence":"unknown","gap_events":0,
                        "stop_code":None,"stop_at":None}
        self._invalid=0
        self._counter=Counter()
        self._unknown=Counter()
        self._known={DIR_C:{0,0x0e,0x10,0x12,0x14,0x18,0x1d,0x1e,0x24,0x26,0x2a,0x2c},
                     DIR_M:{1,5,8,0x0f,0x11,0x13,0x15,0x19,0x1c,0x1f,0x25,0x27,0x2b,0x2d}}
        self._calibration_pending=False

    def _clear_geometry(self):
        self._design=None;self._design_name=None
        self._progress.update(total_stitches=None,percent=None,block_index=None,confidence="unknown")
    def _reset_progress(self):
        self._progress_name=None
        self._progress.update(reported_stitch=None,total_stitches=None,percent=None,block_index=None,
                              last_update=None,phase="not_observed",status_code=None,confidence="unknown",
                              gap_events=0,stop_code=None,stop_at=None)
    def _fail(self,reason):
        if self._transfer is not None:
            self._transfer["error"]=reason
            self._transfer["phase"]="invalid_or_incomplete"
            self._transfer["verified"]=False
            self._transfer["readback_verified"]=False
        self._clear_geometry()
    def _full(self,t):
        return (not t["error"] and t["header_ack"] and
                len(t["parts"])==len(t["acks"])==t["block_count"])
    def _publish(self,t,timestamp):
        if not (self._full(t) and t["finalize_sent"] and t["finish_ack"] and t["completion_code"]==0):
            return
        if t["verified"]:return
        payload=b"".join(t["parts"][i] for i in range(t["block_count"]))
        if len(payload)!=t["size_bytes"] or sum(payload)!=t["checksum"]:
            self._fail("transfer length or sum mismatch");return
        try:d=decode_zhs(payload)
        except ValueError as exc:
            self._fail("ZHS: "+str(exc));return
        self._design=d;self._design_name=t["name"]
        t.update(verified=True,phase="accepted_observed",accepted_at=timestamp,
                 sha256=d["sha256"])
        self._reset_progress()

    def observe(self,direction:str,data:bytes,timestamp:float):
        """Consume an observed datagram. No side effects except in-memory state."""
        with self._lock:
            if (direction not in self._known or not isinstance(data,(bytes,bytearray)) or
                len(data)<4 or len(data)>65535 or _u16(data,0)!=len(data)-2 or
                reduce(xor,data,0)!=0 or not isinstance(timestamp,(float,int)) or
                not math.isfinite(timestamp)):
                self._invalid+=1;return
            op=data[3];self._counter[(direction,op)]+=1
            if op not in self._known[direction]:
                self._unknown[(direction,op)]+=1
            if direction==DIR_M:self._machine["last_response_at"]=timestamp
            self._observe_valid(direction,bytes(data),timestamp)

    def _observe_valid(self,direction,d,ts):
        op=d[3];n=len(d);out=direction==DIR_C;t=self._transfer
        if out:
            if op==0x0e and n==76:
                size,checksum=_u32(d,4),_u32(d,72);name=_name(d[8:72])
                self._clear_geometry();self._reset_progress()
                self._transfer={"phase":"header_observed","name":name,
                    "size_bytes":size,"checksum":checksum,"block_count":(size+255)//256,
                    "parts":{},"acks":set(),"header_ack":False,"finalize_sent":False,
                    "finish_ack":False,"completion_code":None,"verified":False,
                    "readback_verified":False,"accepted_at":None,"sha256":None,"error":None}
                if not (0<size<=MAX_FILE and name):self._fail("invalid transfer header")
            elif op==0x10 and t is not None and not t["verified"]:
                if t["error"]:return
                if n!=273:self._fail("unexpected data block size");return
                cumulative,count,idx=struct.unpack_from("<III",d,4)
                size=t["size_bytes"];expected=min(256,size-idx*256)
                if (count!=t["block_count"] or not 0<=idx<count or expected<=0 or
                    cumulative!=min((idx+1)*256,size)):
                    self._fail("inconsistent block metadata");return
                data=d[16:16+expected]
                existing=t["parts"].get(idx)
                if existing is not None and data!=existing:
                    self._fail("conflicting duplicate block");return
                t["parts"][idx]=data
                t["phase"]="receiving_blocks"
            elif op==0x24 and n==5 and d[4]==1 and t is not None and not t["verified"]:
                if self._full(t):t["finalize_sent"]=True;t["phase"]="awaiting_completion"
            elif op==0x2c and n==4:
                self._calibration_pending=True
                self._machine["calibration_result"]=None
            return
        if op==1 and n==179:
            flag=d[4]
            # Broadcast discoveries can arrive throughout sewing: do not treat them
            # as a new selected session or overwrite the active design.
            if flag in (0,2,3):
                self._machine["selection_code"]=flag
                if flag in (0,2):
                    size=_u32(d,95);name=_name(d[99:163])
                    self._machine["storage_size_bytes"]=size
                    if self._design and (name!=self._design_name or size!=t["size_bytes"]):
                        self._clear_geometry();self._reset_progress()
        elif op==0x1f and n==5:self._machine["status_code"]=d[4]
        elif op==0x19 and n==8:self._machine["hoop_code"]=_u32(d,4)
        elif op==0x2d and n==5 and self._calibration_pending:
            self._calibration_pending=False;self._machine["calibration_result"]=d[4]
        elif op==0x0f and n==4 and t is not None and not t["error"] and not t["verified"]:
            t["header_ack"]=True;t["phase"]="header_ack_observed"
        elif op==0x11 and n==8 and t is not None and not t["error"] and not t["verified"]:
            idx=_u32(d,4)
            if idx in t["parts"]:
                t["acks"].add(idx)
                if self._full(t):t["phase"]="all_blocks_acked"
        elif op==0x05 and n==8 and t is not None and t["finalize_sent"] and not t["verified"]:
            t["completion_code"]=_u32(d,4)
            if t["completion_code"]!=0:self._fail("nonzero completion code")
            else:self._publish(t,ts)
        elif op==0x25 and n==4 and t is not None and t["finalize_sent"] and not t["verified"]:
            t["finish_ack"]=True;self._publish(t,ts)
        elif op==0x13 and n==77:
            size,checksum,page=_u32(d,4),_u32(d,72),d[76]
            name=_name(d[8:72])
            self._machine.update(storage_size_bytes=size,storage_checksum=checksum,storage_page=page)
            if t is not None and t["verified"]:
                t["readback_verified"]=(size==t["size_bytes"] and checksum==t["checksum"]
                                        and page==1 and (not name or name==t["name"]))
                if not t["readback_verified"]:
                    self._clear_geometry()
        elif op==0x08 and n==73:
            name=_name(d[4:68]);idx=_u32(d,68);status=d[72]
            p=self._progress;old=p["reported_stitch"]
            if self._progress_name==name and old is not None and idx not in (old,old+1):
                p["gap_events"]+=1
            elif self._progress_name!=name:p["gap_events"]=0
            self._progress_name=name
            p.update(reported_stitch=idx,last_update=ts,status_code=status,
                     phase="progress_observed",stop_code=None,stop_at=None,
                     total_stitches=None,percent=None,block_index=None,confidence="index_only")
            if self._design is not None and name==self._design_name and 0<=idx<=self._design["total_stitches"]:
                total=self._design["total_stitches"]
                p.update(total_stitches=total,percent=idx*100./total,confidence="matching_accepted_design")
                for i,block in enumerate(self._design["blocks"]):
                    if block["start_stitch"]<=idx<=block["end_stitch"]:p["block_index"]=i;break
        elif op==0x1c and n==8:
            self._progress.update(phase="interrupt_observed",stop_code=_u32(d,4),stop_at=ts)

    def snapshot(self)->dict:
        with self._lock:
            t=self._transfer
            transfer={"phase":"not_observed","verified":False,"readback_verified":False,
                      "size_bytes":None,"blocks_received":0,"blocks_acked":0,"block_count":None}
            if t is not None:
                transfer.update({k:v for k,v in t.items() if k not in ("name","parts","acks")})
                transfer["blocks_received"]=len(t["parts"]);transfer["blocks_acked"]=len(t["acks"])
            unknown={f"{k[0]}:0x{k[1]:02x}":v for k,v in sorted(self._unknown.items())}
            return {"transfer":copy.deepcopy(transfer),"progress":copy.deepcopy(self._progress),
                    "machine":copy.deepcopy(self._machine),"unknown_opcodes":unknown,
                    "invalid_frames":self._invalid,"packets_observed":sum(self._counter.values())}

    def design(self)->dict|None:
        with self._lock:
            return copy.deepcopy(self._design)

