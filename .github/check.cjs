const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict')
const file=require('node:path').join(__dirname,'..','index.html')
let page=fs.readFileSync(file,'utf8')
const original=page
for(const tag of ['script','style']){
 const pattern=new RegExp(tag+'-src [^;]+;')
 const hashes=new Set()
 for(const [,code] of page.matchAll(new RegExp('<'+tag+'>([\\s\\S]*?)</'+tag+'>','gi'))){
  hashes.add("'sha256-"+crypto.createHash('sha256').update(code.replace(/\r\n?/g,'\n')).digest('base64')+"'")
 }
 assert(hashes.size && pattern.test(page))
 page=page.replace(pattern,tag+'-src '+[...hashes].join(' ')+';')
}
for(const directive of ["default-src 'none'","base-uri 'none'","object-src 'none'","form-action 'none'","connect-src 'none'","trusted-types 'none'","require-trusted-types-for 'script'"]){
 assert(page.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1].split('; ').includes(directive),directive)
}
assert(!/unsafe-inline|unsafe-eval|\.innerHTML\s*=|document\.write\(|<script\s|<[^>]+\s(?:style|on\w+)\s*=/i.test(page),'Review inline markup and HTML injection sinks')
for(const [link] of page.matchAll(/<a\s[^>]+>/gi)){
 if(link.includes('target="_blank"'))assert(link.includes('rel="noopener noreferrer"'))
 assert(!/href="(?:javascript:|http:|data:)/i.test(link))
}
if(process.argv.includes('--refresh'))fs.writeFileSync(file,page)
else assert(original===page,'Review changes first. Refresh hashes with node .github/check.cjs --refresh')
console.log('Page policy and link checks passed')
