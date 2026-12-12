"""Shared browser download for retained scan artifacts in History and Evidence Library."""

SCAN_DOWNLOAD_JS = r'''
async function prepareScanDownload(url,fallback,xmlOnly=false){
  const response=await fetch(url,{credentials:'same-origin'});
  if(!response.ok){
    const error=await response.json().catch(()=>null);
    throw Error(error?.detail||'Evidence download failed ('+response.status+').');
  }
  if(xmlOnly&&!/^application\/xml(?:;|$)/i.test(response.headers.get('content-type')||''))
    throw Error('Expected XML. Check your sign-in and try again.');
  const blob=await response.blob();
  if(xmlOnly&&!blob.size)throw Error('The XML file is empty. Check the retained record.');
  const save=document.createElement('a');
  const disposition=response.headers.get('content-disposition')||'';
  save.download=disposition.match(/filename="?([^";]+)"?(?:;|$)/i)?.[1]||fallback;
  const href=URL.createObjectURL(blob);
  try{
    save.href=href;
    document.body.append(save);
    save.click();
  }finally{
    save.remove();
    setTimeout(()=>URL.revokeObjectURL(href),30000);
  }
}
'''
