extern crate zigzag_core as zigzag;
mod encode;
use zigzag::{design::{Design,Block,Run},formats::read::read_stitch_file,geom::P};
// Needle-path inspector also validates MOVE records, which the preview omits.
fn motion_bounds(data:&[u8],w:u16,h:u16)->anyhow::Result<()> {
 let start=u32::from_le_bytes(data.get(15..19).ok_or_else(||anyhow::anyhow!("Missing stitch offset"))?.try_into()?) as usize;
 let records=data.get(start..).ok_or_else(||anyhow::anyhow!("Invalid stitch offset"))?;
 let header_word=|i:usize| i16::from_le_bytes([data[i],data[i+1]]) as i32;
 let expected=(header_word(30),-header_word(34),header_word(28),-header_word(36));
 let scan=|extended:bool|{let(mut x,mut y)=(0i32,0i32);let(mut min_x,mut min_y,mut max_x,mut max_y)=(i32::MAX,i32::MAX,i32::MIN,i32::MIN);let mut inside=true;for r in records.chunks_exact(3){if r[0]==0x80{break}if matches!(r[0],1|2){let component=|n:u8|{let n=i32::from(n as i8);if extended&&n.abs()>=63{n+n.signum()}else{n}};x+=component((r[1]&0x55)|(r[2]&0xaa));y-=component((r[2]&0x55)|(r[1]&0xaa));inside&=x.abs()<=i32::from(w)*5&&y.abs()<=i32::from(h)*5;if r[0]==2{min_x=min_x.min(x);min_y=min_y.min(y);max_x=max_x.max(x);max_y=max_y.max(y);}}}((min_x,min_y,max_x,max_y),inside)};
 let normal=scan(false);let extended=scan(true);let chosen=if normal.0!=expected&&extended.0==expected{extended}else{normal};anyhow::ensure!(chosen.1,"ZHS carriage move exceeds physical hoop");Ok(())
}
fn main()->anyhow::Result<()> {
 let args:Vec<_>=std::env::args_os().collect();anyhow::ensure!(args.len()==5,"usage: aurora-convert INPUT OUTPUT WIDTH HEIGHT");
 let w:u16=args[3].to_string_lossy().parse()?;let h:u16=args[4].to_string_lossy().parse()?;anyhow::ensure!(matches!((w,h),(50,70)|(120,180)),"Unsupported hoop");
 let p=std::path::Path::new(&args[1]);let ext=p.extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase();let source=std::fs::read(p)?;
 let file=read_stitch_file(&source,&ext)?;anyhow::ensure!(file.notes.is_empty()&&!file.incomplete,"Input contains warnings or missing stitches: {:?}",file.notes);
 let (bytes,rotated)=match ext.as_str(){
 "pes"=>{let mut d=Design{name:p.file_stem().unwrap_or_default().to_string_lossy().into(),blocks:file.blocks.into_iter().map(|b|Block{color:b.color,runs:b.runs.into_iter().map(|pts|Run{pts,trim_before:false}).collect()}).collect(),..Default::default()};let b=d.bounds();let rotated=b.width()>f64::from(w)*10.&&b.height()<=f64::from(w)*10.&&b.width()<=f64::from(h)*10.;if rotated{for p in d.blocks.iter_mut().flat_map(|b|&mut b.runs).flat_map(|r|&mut r.pts){*p=P::new(-p.y,p.x);}}anyhow::ensure!(d.blocks.iter().flat_map(|b|&b.runs).flat_map(|r|&r.pts).all(|p|p.x.abs()<=f64::from(w)*5.&&p.y.abs()<=f64::from(h)*5.),"PES outside hoop; position/center it in ZigZag");let z=encode::zhs_from_paths(&d,(f64::from(h),f64::from(w)))?;encode::verify_paths(&z,&d)?;(z,rotated)},
 "zhs"=>{anyhow::ensure!(source.len()>=48&&u16::from_le_bytes([source[44],source[45]])==h*10&&u16::from_le_bytes([source[46],source[47]])==w*10,"ZHS hoop header does not match Aurora");(source,false)},_=>anyhow::bail!("Use PES or ZHS")};
 anyhow::ensure!(bytes.len()<=1<<20,"Design exceeds 1 MiB");let decoded=read_stitch_file(&bytes,"zhs")?;anyhow::ensure!(decoded.notes.is_empty()&&!decoded.incomplete,"ZHS verification failed");let mut n=0usize;let(mut min_x,mut min_y,mut max_x,mut max_y)=(f64::INFINITY,f64::INFINITY,f64::NEG_INFINITY,f64::NEG_INFINITY);for p in decoded.blocks.iter().flat_map(|b|&b.runs).flatten(){anyhow::ensure!(p.x.abs()<=f64::from(w)*5.&&p.y.abs()<=f64::from(h)*5.,"ZHS needle point outside hoop");n+=1;min_x=min_x.min(p.x);min_y=min_y.min(p.y);max_x=max_x.max(p.x);max_y=max_y.max(p.y)}anyhow::ensure!(n>0,"No stitches");motion_bounds(&bytes,w,h)?;std::fs::write(&args[2],&bytes)?;println!("{{\"bytes\":{},\"stitches\":{},\"colors\":{},\"width_mm\":{},\"height_mm\":{},\"rotated_90\":{}}}",bytes.len(),n,decoded.blocks.len(),(max_x-min_x)/10.,(max_y-min_y)/10.,rotated);Ok(())
}

#[cfg(test)]
#[test]
fn detects_jump_outside_even_when_needle_is_inside() {
 let mut b=vec![0u8;48];b[15..19].copy_from_slice(&48u32.to_le_bytes());b[28..30].copy_from_slice(&221i16.to_le_bytes());b[30..32].copy_from_slice(&221i16.to_le_bytes());
 let mut append=|op:u8,dx:i8|{let x=dx as u8;b.extend([op,x&0x55,x&0xaa]);};
 append(1,100);append(1,100);append(1,100);append(1,-80);append(2,1);append(0x80,0);
 assert!(motion_bounds(&b,50,70).is_err());
}
