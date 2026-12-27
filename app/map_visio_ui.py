"""Browser-only Visio drawing writer for the Technical Map sharing projection."""

VISIO_SCRIPT = r'''
const visioDrawing=(()=>{
  const ns='http://schemas.microsoft.com/office/visio/2012/main';
  const rel='http://schemas.microsoft.com/visio/2010/relationships/';
  const r='http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  const mime='application/vnd.ms-visio.drawing.main+xml';
  const xml=s=>'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'+s;
  const escape=value=>String(value).replace(/[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu,'\ufffd')
    .replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
  const fmt=n=>{
    if(!Number.isFinite(n))throw Error('Invalid drawing coordinate');
    return String(+n.toFixed(8));
  };
  const cell=(n,v,f='')=>'<Cell N="'+n+'" V="'+escape(typeof v==='number'?fmt(v):v)+'"'+(f?' F="'+escape(f)+'"':'')+'/>';
  const cells=values=>Object.entries(values).map(([n,v])=>cell(n,v)).join('');
  const section=(name,body)=>'<Section N="'+name+'">'+body+'</Section>';
  const row=(i,body,type='')=>'<Row IX="'+i+'"'+(type?' T="'+type+'"':'')+'>'+body+'</Row>';

  // UTF-8 XML parts or the two binary handoff files. ZIP STORE avoids a network or library dependency.
  function archive(parts,type='application/vnd.ms-visio.drawing'){
    const encode=new TextEncoder(),files=[],directory=[];
    const table=Uint32Array.from({length:256},(_,crc)=>{
      for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);
      return crc;
    });
    let offset=0,size=0;
    for(const [path,source] of Object.entries(parts)){
      const name=encode.encode(path),bytes=typeof source==='string'?encode.encode(xml(source)):source;
      if(offset+bytes.length>0x7fffffff)throw Error('Drawing too large');
      let crc=0xffffffff;
      for(const byte of bytes)crc=(crc>>>8)^table[(crc^byte)&255];
      const entry=new DataView(new ArrayBuffer(46));
      const u16=(i,n)=>entry.setUint16(i,n,true),u32=(i,n)=>entry.setUint32(i,n,true);
      u32(0,0x02014b50);u16(4,20);u16(6,20);u16(8,0x800);u16(14,33);
      u32(16,crc^0xffffffff);u32(20,bytes.length);u32(24,bytes.length);u16(28,name.length);u32(42,offset);
      const header=new Uint8Array(30);
      new DataView(header.buffer).setUint32(0,0x04034b50,true);
      header.set(new Uint8Array(entry.buffer,6,26),4);
      files.push(header,name,bytes);directory.push(entry,name);
      offset+=30+name.length+bytes.length;size+=46+name.length;
    }
    const end=new DataView(new ArrayBuffer(22)),count=Object.keys(parts).length;
    end.setUint32(0,0x06054b50,true);end.setUint16(8,count,true);end.setUint16(10,count,true);
    end.setUint32(12,size,true);end.setUint32(16,offset,true);
    return new Blob([...files,...directory,end],{type});
  }

  function pack(width,height,page){
    const link=(kind,target)=>'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'+
      '<Relationship Id="rId1" Type="'+rel+kind+'" Target="'+target+'"/></Relationships>';
    const root=(name,body)=>'<'+name+' xmlns="'+ns+'" xmlns:r="'+r+'" xml:space="preserve">'+body+'</'+name+'>';
    const paper=cells({PageWidth:width,PageHeight:height,PageScale:1,DrawingScale:1,DrawingSizeType:0,DrawingScaleType:0});
    return archive({
      '[Content_Types].xml':'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'+
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'+
        '<Default Extension="xml" ContentType="application/xml"/>'+
        '<Override PartName="/visio/document.xml" ContentType="'+mime+'"/>'+
        '<Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/>'+
        '<Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/></Types>',
      '_rels/.rels':link('document','visio/document.xml'),
      'visio/document.xml':root('VisioDocument','<DocumentSettings DefaultTextStyle="0" DefaultLineStyle="0" DefaultFillStyle="0" DefaultGuideStyle="0"/>'+
        '<FaceNames><FaceName Name="Arial"/></FaceNames><StyleSheets><StyleSheet ID="0" NameU="No Style" Name="No Style"/></StyleSheets><DocumentSheet/>'),
      'visio/_rels/document.xml.rels':link('pages','pages/pages.xml'),
      'visio/pages/pages.xml':root('Pages','<Page ID="0" NameU="Topology" Name="Topology"><PageSheet>'+paper+'</PageSheet><Rel r:id="rId1"/></Page>'),
      'visio/pages/_rels/pages.xml.rels':link('page','page1.xml'),
      'visio/pages/page1.xml':root('PageContents',page)
    });
  }

  function transform(x,y,w,h){
    return cells({PinX:x,PinY:y,Width:w,Height:h})+cell('LocPinX',w/2,'Width*0.5')+cell('LocPinY',h/2,'Height*0.5')+cell('Angle',0);
  }
  function label(lines,w,h,x,y,size,color,bold=false,rotate=false,angle=0){
    if(!lines.length)return null;
    return {format:cells({TxtPinX:x,TxtPinY:y,TxtWidth:w,TxtHeight:h,TxtLocPinX:w/2,TxtLocPinY:h/2,
      LeftMargin:0,RightMargin:0,TopMargin:0,BottomMargin:0,VerticalAlign:1})+cell('TxtAngle',angle,rotate?'-Angle':''),
      content:section('Character',row(0,cells({Font:'Arial',Size:size,Color:color,Style:bold?1:0})))+
      section('Paragraph',row(0,cells({HorzAlign:1,SpLine:-1.05})))+
      '<Text><cp IX="0"/><pp IX="0"/>'+lines.map(escape).join('\n')+'</Text>'};
  }
  const withSections=(text,sections)=>text?text.format+sections+text.content:sections;
  const shape=(id,name,body)=>'<Shape ID="'+id+'" NameU="'+name+'.'+id+'" Type="Shape" LineStyle="0" FillStyle="0" TextStyle="0">'+body+'</Shape>';
  const style=(stroke,fill,weight,pattern=1)=>cells({LineWeight:weight,LineColor:stroke,LinePattern:pattern,
    FillForegnd:fill||'#FFFFFF',FillPattern:fill?1:0});
  // Normalized linework in each shape's local coordinate system.
  const rectangle=[[0,0],[1,0],[1,1],[0,1],[0,0]];
  const outlines={
    router:[Array.from({length:33},(_,i)=>[.5+.5*Math.cos(i*Math.PI/16),.5+.5*Math.sin(i*Math.PI/16)]),
      [[.18,.5],[.82,.5]],[[.7,.65],[.82,.5],[.7,.35]],[[.3,.65],[.18,.5],[.3,.35]],[[.5,.18],[.5,.82]]],
    firewall:[rectangle,[[0,.33],[1,.33]],[[0,.67],[1,.67]],[[.5,0],[.5,.33]],[[.25,.33],[.25,.67]],[[.75,.33],[.75,.67]],[[.5,.67],[.5,1]]],
    switch:[rectangle,...[.18,.39,.6,.81].map(x=>[[x-.05,.3],[x+.05,.3],[x+.05,.7],[x-.05,.7],[x-.05,.3]])],
    server:[rectangle,[[0,.33],[1,.33]],[[0,.67],[1,.67]],...[.16,.5,.84].map(y=>[[.17,y],[.4,y]])],
    printer:[[[0,.2],[0,.75],[.2,.75],[.2,1],[.8,1],[.8,.75],[1,.75],[1,.2],[.8,.2],[.8,0],[.2,0],[.2,.2],[0,.2]],[[.2,.75],[.8,.75]],[[.2,.2],[.2,.4],[.8,.4],[.8,.2]]],
    phone:[[[.23,0],[.77,0],[.77,1],[.23,1],[.23,0]],[[.23,.16],[.77,.16]],[[.23,.85],[.77,.85]]],
    laptop:[[[0,0],[.1,.25],[.1,1],[.9,1],[.9,.25],[1,0],[0,0]],[[.1,.25],[.9,.25]]],
    endpoint:[[[0,.18],[.13,0],[.87,0],[1,.18],[1,.82],[.87,1],[.13,1],[0,.82],[0,.18]],
      [[.24,.5],[.76,.5]],[[.5,.24],[.5,.76]]],
    pc:[[[0,.22],[1,.22],[1,1],[0,1],[0,.22]],[[.5,.22],[.5,0]],[[.25,0],[.75,0]]],
    wireless:[[[0,.7],[.25,.92],[.5,1],[.75,.92],[1,.7]],[[.16,.45],[.5,.64],[.84,.45]],[[.34,.23],[.5,.31],[.66,.23]],[[.5,0],[.5,.1]]],
    unknown:[[[0,.5],[.5,1],[1,.5],[.5,0],[0,.5]]]
  };
  function geometry(paths,w,h,fill){
    return '<Section N="Geometry" IX="0">'+cells({NoFill:fill?0:1,NoLine:0})+
      paths.flatMap(path=>path.map(([x,y],i)=>({x,y,i}))).map(({x,y,i},k)=>row(k+1,
        cell('X',w*x,'Width*'+fmt(x))+cell('Y',h*y,'Height*'+fmt(y)),i?'LineTo':'MoveTo')).join('')+'</Section>';
  }

  function drawing({width,height,nodes,links,heading,subtitle,legend}){
    if(!nodes.length||width<=0||height<=0)throw Error('Empty diagram');
    const scale=1/96,connections=[],wires=[],shapes=[];
    let next=0;
    const boxes=nodes.map(n=>{
      const net=n.kind==='subnet',w=net?n.w:({server:36,switch:84,router:72}[n.kind]||56);
      const h=net?n.h:({server:54,switch:32,router:44}[n.kind]||42);
      return {...n,id:++next,net,w:w*scale,h:h*scale,x:n.x*scale,y:(height-n.y+(net?0:32))*scale,ports:[]};
    });
    // Glue to explicit connection rows. Only sequential page-local references
    // are used in formulas, even when a displayed name resembles a formula.
    function attach(box,point,id,begin){
      const [px,py]=point;
      const x=px*scale,y=(height-py)*scale;
      const ix=box.ports.length;
      box.ports.push([.5+(x-box.x)/box.w,.5+(y-box.y)/box.h]);
      const ref='Sheet.'+box.id+'!Connections.',side=begin?'Begin':'End';
      const formula='PAR(PNT('+ref+'X'+(ix+1)+','+ref+'Y'+(ix+1)+'))';
      connections.push('<Connect FromSheet="'+id+'" FromCell="'+side+'X" FromPart="'+(begin?9:12)+
        '" ToSheet="'+box.id+'" ToCell="Connections.X'+(ix+1)+'" ToPart="'+(100+ix)+'"/>');
      return {x,y,cells:cell(side+'X',x,formula)+cell(side+'Y',y,formula)};
    }
    for(const link of links){
      const id=++next,points=link.points;
      const a=attach(boxes[link.from],points[0],id,true),b=attach(boxes[link.to],points.at(-1),id,false);
      const dx=b.x-a.x,dy=b.y-a.y,length=Math.hypot(dx,dy),angle=Math.atan2(dy,dx);
      if(length<1e-7)throw Error('Coincident connector ends');
      const local=([x,y])=>{
        const u=x*scale-a.x,v=(height-y)*scale-a.y;
        return [(u*dx+v*dy)/length,(v*dx-u*dy)/length];
      };
      const line=points.map((p,i)=>{
        const [x,y]=local(p);
        return row(i+1,cell('X',x,'Width*'+fmt(x/length))+cell('Y',y),i?'LineTo':'MoveTo');
      });
      const [tx,ty]=link.caption&&!link.caption.center?local(link.caption.at):[length/2,0];
      const caption=link.caption?label([link.caption.text],Math.max(2,Math.min(3,link.caption.text.length*.08)),.26,tx,ty,13*scale,link.color,true,true,-angle):'';
      const geom='<Section N="Geometry" IX="0">'+cells({NoFill:1,NoLine:0})+line.join('')+'</Section>';
      wires.push(shape(id,'Link',cell('PinX',(a.x+b.x)/2,'(BeginX+EndX)*0.5')+
        cell('PinY',(a.y+b.y)/2,'(BeginY+EndY)*0.5')+
        cell('Width',length,'SQRT((EndX-BeginX)^2+(EndY-BeginY)^2)')+cell('Height',0)+
        cell('LocPinX',length/2,'Width*0.5')+cell('LocPinY',0)+cell('Angle',angle,'ATAN2(EndY-BeginY,EndX-BeginX)')+
        a.cells+b.cells+style(link.color,null,link.weight*scale,link.pattern)+
        cell('ShapeRouteStyle',16)+cell('TextBkgnd',2)+withSections(caption,geom)));
    }
    for(const n of boxes){
      const {id,x,y,w,h,kind,net,ports}=n;
      const paths=net?[rectangle]:outlines[kind]||outlines.unknown;
      const stroke=n.dim?'#A7B2BB':n.color||({firewall:'#A54725',server:'#13504D',laptop:'#544976'}[kind]||'#205671');
      const fill=n.dim?'#F4F6F8':n.fill||({firewall:'#FFD6B1',server:'#BDE5DA',laptop:'#DCD7F3'}[kind]||'#CDE4F1');
      const glue=ports.length?section('Connection',ports.map(([u,v],i)=>row(i,
        cell('X',w*u,'Width*'+fmt(u))+cell('Y',h*v,'Height*'+fmt(v))+cells({DirX:0,DirY:0,Type:0}))).join('')):'';
      const text=label(n.lines,(n.wLabel-6)*scale,net ? .62 : .74,w/2,net?(n.frame?h-.31:h/2):-.38,
        n.size*scale,n.dim?'#89959F':'#193249',net);
      const geom=geometry(paths,w,h,kind!=='wireless');
      shapes.push({net,body:shape(id,net?'Subnet':'Device',transform(x,y,w,h)+style(stroke,fill,(net?1.5:2.4)*scale,n.pattern||1)+
        (net||!ports.length?'':cell('TextBkgnd',2))+withSections(text,glue+geom))});
    }
    function banner(text,y,size,bold){
      const w=(width-44)*scale,h=size*1.5*scale;
      return shape(++next,'Caption',transform(width*scale/2,(height-y)*scale,w,h)+
        style('#FFFFFF',null,0,0)+withSections(label([text],w,h,w/2,h/2,size*scale,'#244257',bold),geometry([rectangle],w,h,false)));
    }
    const content=wires.join('')+shapes.filter(n=>n.net).map(n=>n.body).join('')+
      shapes.filter(n=>!n.net).map(n=>n.body).join('')+banner(heading,30,22,true)+banner(subtitle,59,15,false)+
      banner(legend,height-36,14,false);
    return pack(width*scale,height*scale,'<Shapes>'+content+'</Shapes>'+(connections.length?'<Connects>'+connections.join('')+'</Connects>':''));
  }
  // Lossless tiles of the sanitized SVG. All PDF syntax is ASCII, so
  // offsets are byte positions. No operator text is interpolated into PDF.
  async function compressedRgb(canvas){
    const {width,height}=canvas;
    const rgba=canvas.getContext('2d').getImageData(0,0,width,height).data;
    for(let i=0,j=0;i<rgba.length;i+=4){
      rgba[j++]=rgba[i];rgba[j++]=rgba[i+1];rgba[j++]=rgba[i+2];
    }
    const rgb=new Blob([rgba.subarray(0,width*height*3)]);
    return new Response(rgb.stream().pipeThrough(new CompressionStream('deflate'))).blob();
  }
  async function snapshotPdf({W,H,tiles},w,h){
    const scale=Math.min(.75,14400/Math.max(w,h));
    const [pw,ph]=[w,h].map(n=>fmt(n*scale));
    const images=[],refs=[];
    let draw='';
    for(const {canvas,x,y} of tiles){
      const {width,height}=canvas,name='/Map'+images.length;
      refs.push(name+' '+(5+images.length)+' 0 R');
      const matrix=[width*pw/W,0,0,height*ph/H,x*pw/W,(H-y-height)*ph/H].map(fmt).join(' ');
      draw+='q\n'+matrix+' cm\n'+name+' Do\nQ\n';
      images.push({width,height,pixels:await compressedRgb(canvas)});
    }
    const chunks=['%PDF-1.4\n'],offsets=[];
    let pos=chunks[0].length;
    function object(dict,stream){
      offsets.push(String(pos).padStart(10,'0')+' 00000 n \n');
      const body=new Blob([offsets.length+' 0 obj\n<< '+dict+' >>\n',
        ...(stream?['stream\n',stream,'\nendstream\n']:[]),'endobj\n']);
      chunks.push(body);pos+=body.size;
    }
    object('/Type /Catalog /Pages 2 0 R');
    object('/Type /Pages /Kids [3 0 R] /Count 1');
    object('/Type /Page /Parent 2 0 R /MediaBox [0 0 '+pw+' '+ph+'] /Resources << /XObject << '+refs.join(' ')+' >> >> /Contents 4 0 R');
    object('/Length '+draw.length,draw);
    for(const {width,height,pixels} of images)object('/Type /XObject /Subtype /Image /Width '+width+' /Height '+height+
      ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length '+pixels.size,pixels);
    const size=offsets.length+1;
    chunks.push('xref\n0 '+size+'\n0000000000 65535 f \n',...offsets,'trailer\n<< /Size '+size+' /Root 1 0 R >>\nstartxref\n'+pos+'\n%%EOF\n');
    return new Blob(chunks,{type:'application/pdf'});
  }
  drawing.bundle=async(vsdx,image,w,h)=>{
    const pdf=await snapshotPdf(image,w,h);
    return archive({
      'NCT-Topology.vsdx':new Uint8Array(await vsdx.arrayBuffer()),
      'NCT-Topology.pdf':new Uint8Array(await pdf.arrayBuffer())
    },'application/zip');
  };
  return drawing;
})();
'''
