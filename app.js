
(()=>{
'use strict';

const $=id=>document.getElementById(id);
const LEGACY_KEY='ct_records_v1';
const LEGACY_PRICE='ct_price_v1';
const PROFILE_PREFIX='ct_profile_v2_';
const PBKDF2_ITERATIONS=310000;

let data=[];
let standard=0.60;
let editing=null;
let activeTour=null;
let cryptoKey=null;
let busy=false;

const encoder=new TextEncoder();
const decoder=new TextDecoder();

const today=()=>{
 const d=new Date();
 return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
};

const money=n=>Number(n||0).toLocaleString('de-DE',{
 minimumFractionDigits:2,maximumFractionDigits:2
})+' €';

const dateFmt=s=>new Date(s+'T12:00:00').toLocaleDateString('bg-BG');
const sorted=a=>[...a].sort((x,y)=>y.date.localeCompare(x.date));
const sum=a=>a.reduce((v,r)=>v+r.packages*r.price,0);
const packs=a=>a.reduce((v,r)=>v+r.packages,0);

const bytesToBase64=b=>{
 let s='';
 new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));
 return btoa(s);
};

const base64ToBytes=s=>{
 const raw=atob(s);
 return Uint8Array.from(raw,c=>c.charCodeAt(0));
};

function profileKey(tour){
 return PROFILE_PREFIX+tour;
}

function validTour(value){
 return /^[a-zA-Z0-9_-]{1,30}$/.test(value);
}

function showMessage(message,isError=true){
 $('authMessage').textContent=message;
 $('authMessage').style.color=isError?'#ff8b9b':'#21d6a0';
}

function showAuth(mode){
 $('authScreen').style.display='flex';
 document.body.classList.remove('authenticated');
 $('loginForm').classList.toggle('active',mode==='login');
 $('registerForm').classList.toggle('active',mode==='register');
 $('loginTab').classList.toggle('active',mode==='login');
 $('registerTab').classList.toggle('active',mode==='register');
 showMessage('');
}

function showApp(){
 $('authScreen').style.display='none';
 document.body.classList.add('authenticated');
 $('activeTour').textContent='Тур № '+activeTour;
 $('date').value=today();
 $('monthPicker').value=today().slice(0,7);
 $('price').value=standard.toFixed(2);
 $('defaultPrice').value=standard.toFixed(2);
 $('packages').value='';
 editing=null;
 $('save').textContent='Запази дневния отчет';
 $('message').textContent='';
 calc();
 stats();
}

async function deriveKey(password,salt){
 const material=await crypto.subtle.importKey(
  'raw',encoder.encode(password),'PBKDF2',false,['deriveKey']
 );
 return crypto.subtle.deriveKey({
  name:'PBKDF2',
  salt,
  iterations:PBKDF2_ITERATIONS,
  hash:'SHA-256'
 },material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}

async function encryptProfile(key,obj){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const plaintext=encoder.encode(JSON.stringify(obj));
 const encrypted=await crypto.subtle.encrypt(
  {name:'AES-GCM',iv},key,plaintext
 );
 return {
  version:2,
  iv:bytesToBase64(iv),
  ciphertext:bytesToBase64(encrypted)
 };
}

async function decryptProfile(key,record){
 const decrypted=await crypto.subtle.decrypt(
  {name:'AES-GCM',iv:base64ToBytes(record.iv)},
  key,
  base64ToBytes(record.ciphertext)
 );
 return JSON.parse(decoder.decode(decrypted));
}

async function saveProfile(){
 if(!activeTour||!cryptoKey)return;
 const encrypted=await encryptProfile(cryptoKey,{
  records:data,
  standardPrice:standard
 });
 localStorage.setItem(profileKey(activeTour),JSON.stringify(encrypted));
}

async function register(tour,password){
 if(!crypto.subtle){
  throw new Error('Този браузър не поддържа необходимото криптиране.');
 }

 const keyName=profileKey(tour);
 if(localStorage.getItem(keyName)){
  throw new Error('Този тур номер вече има профил на това устройство. Използвай Вход.');
 }

 const salt=crypto.getRandomValues(new Uint8Array(16));
 const key=await deriveKey(password,salt);

 let initialData=[];
 let initialPrice=0.60;

 // Прехвърляне на старите отчети към първия профил.
 const legacy=localStorage.getItem(LEGACY_KEY);
 if(legacy){
  try{
   const parsed=JSON.parse(legacy);
   if(Array.isArray(parsed))initialData=parsed;
  }catch(e){}
 }
 const oldPrice=Number(localStorage.getItem(LEGACY_PRICE));
 if(Number.isFinite(oldPrice)&&oldPrice>=0)initialPrice=oldPrice;

 const encrypted=await encryptProfile(key,{
  records:initialData,
  standardPrice:initialPrice
 });

 const profile={
  version:2,
  salt:bytesToBase64(salt),
  iv:encrypted.iv,
  ciphertext:encrypted.ciphertext
 };

 // Профилът се записва едва след успешно криптиране.
 localStorage.setItem(keyName,JSON.stringify(profile));

 if(legacy){
  localStorage.removeItem(LEGACY_KEY);
  localStorage.removeItem(LEGACY_PRICE);
 }

 activeTour=tour;
 cryptoKey=key;
 data=initialData;
 standard=initialPrice;
 showApp();
}

async function login(tour,password){
 if(!crypto.subtle){
  throw new Error('Този браузър не поддържа необходимото криптиране.');
 }

 const raw=localStorage.getItem(profileKey(tour));
 if(!raw)throw new Error('Няма профил с този тур номер на това устройство.');

 const profile=JSON.parse(raw);
 if(profile.version!==2||!profile.salt||!profile.iv||!profile.ciphertext){
  throw new Error('Профилът е невалиден.');
 }

 const key=await deriveKey(password,base64ToBytes(profile.salt));

 let result;
 try{
  result=await decryptProfile(key,profile);
 }catch(e){
  throw new Error('Грешен тур номер или парола.');
 }

 if(!result||!Array.isArray(result.records)){
  throw new Error('Данните в профила са невалидни.');
 }

 data=result.records;
 standard=Number(result.standardPrice);
 if(!Number.isFinite(standard)||standard<0)standard=0.60;

 activeTour=tour;
 cryptoKey=key;
 showApp();
}

function logout(){
 activeTour=null;
 cryptoKey=null;
 data=[];
 standard=0.60;
 editing=null;
 $('packages').value='';
 $('message').textContent='';
 showAuth('login');
}

$('loginTab').onclick=()=>showAuth('login');
$('registerTab').onclick=()=>showAuth('register');

$('registerForm').onsubmit=async e=>{
 e.preventDefault();
 if(busy)return;

 const tour=$('registerTour').value.trim();
 const password=$('registerPassword').value;
 const confirmPassword=$('registerConfirm').value;

 if(!validTour(tour)){
  showMessage('Тур номерът трябва да съдържа до 30 букви, цифри, тирета или долни черти.');
  return;
 }
 if(password.length<8){
  showMessage('Паролата трябва да съдържа поне 8 символа.');
  return;
 }
 if(password!==confirmPassword){
  showMessage('Паролите не съвпадат.');
  return;
 }

 busy=true;
 try{
  await register(tour,password);
 }catch(err){
  showMessage(err.message||'Грешка при регистрацията.');
 }finally{
  busy=false;
 }
};

$('loginForm').onsubmit=async e=>{
 e.preventDefault();
 if(busy)return;

 const tour=$('loginTour').value.trim();
 const password=$('loginPassword').value;

 if(!validTour(tour)){
  showMessage('Въведи валиден тур номер.');
  return;
 }
 if(!password){
  showMessage('Въведи паролата.');
  return;
 }

 busy=true;
 try{
  await login(tour,password);
 }catch(err){
  showMessage(err.message||'Грешка при входа.');
 }finally{
  busy=false;
 }
};

$('logout').onclick=()=>{
 if(confirm('Сигурен ли си, че искаш да излезеш от профила?')){
  logout();
 }
};

$('date').value=today();
$('monthPicker').value=today().slice(0,7);

function calc(){
 $('dailyTotal').textContent=money(
  Number($('packages').value||0)*Number($('price').value||0)
 );
}

$('packages').addEventListener('input',calc);
$('price').addEventListener('input',calc);

function rows(el,a,controls=false){
 $(el).innerHTML=a.length?sorted(a).map(r=>{
  const id=String(r.id).replace(/[^a-zA-Z0-9_-]/g,'');
  return `<div class="entry">
   <div>
    <b>${dateFmt(r.date)}</b>
    <small>${Number(r.packages)} пакета × ${money(r.price)}</small>
    ${controls?`<div class="actions">
     <button data-edit="${id}" type="button">Редакция</button>
     <button class="danger" data-delete="${id}" type="button">Изтрий</button>
    </div>`:''}
   </div>
   <strong>${money(r.packages*r.price)}</strong>
  </div>`;
 }).join(''):'<div class="empty">Няма въведени отчети.</div>';
}

function stats(){
 const now=today();
 const m=data.filter(r=>r.date.startsWith(now.slice(0,7)));

 $('monthHeading').textContent=new Date().toLocaleDateString('bg-BG',{
  month:'long',year:'numeric'
 });
 $('monthTotal').textContent=money(sum(m));
 $('monthPackages').textContent=packs(m);
 $('monthDays').textContent=m.length;
 $('recordCount').textContent=data.length+' записа';
 rows('records',data,true);

 const d=new Date();
 const offset=(d.getDay()+6)%7;
 const start=new Date(d.getFullYear(),d.getMonth(),d.getDate()-offset);
 const end=new Date(start);
 end.setDate(end.getDate()+7);

 const iso=x=>`${x.getFullYear()}-${String(x.getMonth()+1).padStart(2,'0')}-${String(x.getDate()).padStart(2,'0')}`;
 const w=data.filter(r=>r.date>=iso(start)&&r.date<iso(end));

 $('weekTotal').textContent=money(sum(w));
 $('weekMeta').textContent=`${packs(w)} пакета · ${w.length} работни дни`;
 rows('weekRows',w);

 const sel=$('monthPicker').value||now.slice(0,7);
 const mm=data.filter(r=>r.date.startsWith(sel));

 $('chosenTotal').textContent=money(sum(mm));
 $('chosenMeta').textContent=`${packs(mm)} пакета · ${mm.length} работни дни`;
 rows('monthRows',mm);
}

$('save').onclick=async()=>{
 if(!activeTour)return;

 const date=$('date').value;
 const n=Number($('packages').value);
 const p=Number($('price').value);

 if(!date||$('packages').value===''||!Number.isInteger(n)||n<0||
  $('price').value===''||!Number.isFinite(p)||p<0){
  $('message').textContent='Провери датата, броя пакети и цената.';
  return;
 }

 const oldEditing=editing;
 if(oldEditing){
  data=data.map(r=>r.id===oldEditing?{...r,date,packages:n,price:p}:r);
  editing=null;
  $('save').textContent='Запази дневния отчет';
 }else{
  const old=data.find(r=>r.date===date);
  if(old&&!confirm('Има отчет за тази дата. Да го заменя ли?'))return;
  data=data.filter(r=>r.date!==date);
  data.push({id:String(Date.now()),date,packages:n,price:p});
 }

 try{
  await saveProfile();
  stats();
  $('packages').value='';
  $('message').textContent='Отчетът е запазен.';
  calc();
 }catch(e){
  $('message').textContent='Грешка при записването. Направи архив.';
 }
};

$('records').onclick=async e=>{
 const b=e.target.closest('button');
 if(!b)return;

 const r=data.find(x=>String(x.id)===b.dataset.edit||
  String(x.id)===b.dataset.delete);
 if(!r)return;

 if(b.dataset.edit){
  editing=r.id;
  $('date').value=r.date;
  $('packages').value=r.packages;
  $('price').value=r.price;
  $('save').textContent='Запази промените';
  calc();
  window.scrollTo({top:0,behavior:'smooth'});
 }else if(confirm('Да изтрия ли този отчет?')){
  data=data.filter(x=>x.id!==r.id);
  await saveProfile();
  stats();
 }
};

document.querySelectorAll('.tab').forEach(b=>{
 b.onclick=()=>{
  document.querySelectorAll('.tab').forEach(x=>
   x.classList.toggle('active',x===b)
  );
  document.querySelectorAll('.view').forEach(x=>
   x.classList.toggle('active',x.id===b.dataset.view)
  );
 };
});

$('monthPicker').onchange=stats;

$('savePrice').onclick=async()=>{
 const p=Number($('defaultPrice').value);
 if($('defaultPrice').value===''||!Number.isFinite(p)||p<0){
  alert('Въведи валидна цена.');
  return;
 }
 standard=p;
 $('price').value=p.toFixed(2);
 await saveProfile();
 calc();
 alert('Стандартната цена е запазена.');
};

function download(name,blob){
 const a=document.createElement('a');
 const u=URL.createObjectURL(blob);
 a.href=u;
 a.download=name;
 a.click();
 setTimeout(()=>URL.revokeObjectURL(u),1500);
}

$('csv').onclick=()=>{
 const lines=[
  ['Дата','Брой пакети','Цена на пакет (EUR)','Общо (EUR)'],
  ...sorted(data).map(r=>[
   r.date,r.packages,r.price.toFixed(2),
   (r.packages*r.price).toFixed(2)
  ])
 ];
 download('Courier-Tracker-'+activeTour+'.csv',
  new Blob(['\ufeff'+lines.map(row=>
   row.map(v=>'"'+String(v).replace(/"/g,'""')+'"').join(';')
  ).join('\r\n')],{type:'text/csv;charset=utf-8'})
 );
};

$('backup').onclick=()=>{
 download('Courier-Tracker-'+activeTour+'-backup.json',
  new Blob([JSON.stringify({
   version:2,
   tour:activeTour,
   standardPrice:standard,
   records:data
  },null,2)],{type:'application/json'})
 );
};

$('restore').onchange=async e=>{
 const f=e.target.files[0];
 if(!f)return;

 try{
  const obj=JSON.parse(await f.text());
  if(!Array.isArray(obj.records)||
   !confirm('Възстановяването ще замени текущите записи. Продължаваме ли?'))return;

  data=obj.records;
  standard=Number(obj.standardPrice||0.60);
  if(!Number.isFinite(standard)||standard<0)standard=0.60;

  $('defaultPrice').value=standard;
  $('price').value=standard;
  await saveProfile();
  stats();
  alert('Архивът е възстановен.');
 }catch(err){
  alert('Файлът не е валиден архив на Courier Tracker.');
 }
 e.target.value='';
};

$('pdf').onclick=()=>{
 const w=window.open('','_blank');
 if(!w){
  alert('Разреши изскачащите прозорци за този сайт.');
  return;
 }

 const body=sorted(data).map(r=>
  `<tr><td>${dateFmt(r.date)}</td><td>${r.packages}</td>
  <td>${money(r.price)}</td><td>${money(r.packages*r.price)}</td></tr>`
 ).join('');

 w.document.write(`
 <html lang="bg"><meta charset="utf-8">
 <title>Courier Tracker</title>
 <style>
 body{font:14px Arial;padding:25px}
 table{width:100%;border-collapse:collapse}
 td,th{padding:9px;border-bottom:1px solid #ccc;text-align:left}
 h1{font-size:24px}
 </style>
 <h1>Courier Tracker – отчет</h1>
 <p>Тур № ${activeTour}</p>
 <p>Общо пакети: ${packs(data)} | Общо заработено: ${money(sum(data))}</p>
 <table><tr><th>Дата</th><th>Пакети</th><th>Цена</th><th>Общо</th></tr>
 ${body}</table>
 <script>window.onload=()=>window.print()<\/script>
 </html>`);
 w.document.close();
};

if('serviceWorker'in navigator){
 window.addEventListener('load',()=>{
  navigator.serviceWorker.register('./sw.js').catch(()=>{});
 });
}

// Винаги започва заключено. Не се пази активна сесия след презареждане.
showAuth('login');

})();
