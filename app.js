
(()=>{
'use strict';

const $=id=>document.getElementById(id);
const DB_NAME='CourierTrackerDB';
const DB_VERSION=1;
const STORE='profiles';
const ITERATIONS=310000;

let db=null;
let data=[];
let standard=0.60;
let editing=null;
let activeTour=null;
let cryptoKey=null;
let activeSalt=null;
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

function openDatabase(){
 return new Promise((resolve,reject)=>{
  const request=indexedDB.open(DB_NAME,DB_VERSION);

  request.onupgradeneeded=()=>{
   const database=request.result;
   if(!database.objectStoreNames.contains(STORE)){
    database.createObjectStore(STORE,{keyPath:'tour'});
   }
  };

  request.onsuccess=()=>resolve(request.result);
  request.onerror=()=>reject(request.error);
  request.onblocked=()=>reject(new Error('Базата данни е блокирана. Затвори другите отворени прозорци на приложението.'));
 });
}

function dbGet(tour){
 return new Promise((resolve,reject)=>{
  const tx=db.transaction(STORE,'readonly');
  const request=tx.objectStore(STORE).get(tour);
  request.onsuccess=()=>resolve(request.result||null);
  request.onerror=()=>reject(request.error);
 });
}

function dbPut(profile){
 return new Promise((resolve,reject)=>{
  const tx=db.transaction(STORE,'readwrite');
  tx.objectStore(STORE).put(profile);
  tx.oncomplete=()=>resolve();
  tx.onerror=()=>reject(tx.error);
  tx.onabort=()=>reject(tx.error||new Error('Записът беше прекъснат.'));
 });
}

function dbAdd(profile){
 return new Promise((resolve,reject)=>{
  const tx=db.transaction(STORE,'readwrite');
  const request=tx.objectStore(STORE).add(profile);
  tx.oncomplete=()=>resolve();
  tx.onerror=()=>reject(
   request.error||tx.error||new Error('Този профил вече съществува.')
  );
  tx.onabort=()=>reject(
   request.error||tx.error||new Error('Регистрацията беше прекъсната.')
  );
 });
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
  iterations:ITERATIONS,
  hash:'SHA-256'
 },material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}

async function encryptData(key,obj){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const plaintext=encoder.encode(JSON.stringify(obj));
 const encrypted=await crypto.subtle.encrypt(
  {name:'AES-GCM',iv},key,plaintext
 );

 return {
  iv:bytesToBase64(iv),
  ciphertext:bytesToBase64(encrypted)
 };
}

async function decryptData(key,record){
 const decrypted=await crypto.subtle.decrypt(
  {name:'AES-GCM',iv:base64ToBytes(record.iv)},
  key,
  base64ToBytes(record.ciphertext)
 );
 return JSON.parse(decoder.decode(decrypted));
}

async function saveProfile(){
 if(!activeTour||!cryptoKey||!activeSalt){
  throw new Error('Няма активен профил.');
 }

 const encrypted=await encryptData(cryptoKey,{
  records:data,
  standardPrice:standard
 });

 // Запазваме salt при всяко обновяване.
 const profile={
  tour:activeTour,
  version:3,
  salt:bytesToBase64(activeSalt),
  iv:encrypted.iv,
  ciphertext:encrypted.ciphertext,
  updatedAt:new Date().toISOString()
 };

 await dbPut(profile);
}

async function register(tour,password){
 if(!crypto.subtle||!crypto.getRandomValues){
  throw new Error('Браузърът не поддържа необходимото криптиране.');
 }

 const existing=await dbGet(tour);
 if(existing){
  throw new Error('Този тур номер вече има профил. Използвай Вход.');
 }

 const salt=crypto.getRandomValues(new Uint8Array(16));
 const key=await deriveKey(password,salt);

 const profile={
  tour,
  version:3,
  salt:bytesToBase64(salt),
  ...(await encryptData(key,{
   records:[],
   standardPrice:0.60
  })),
  updatedAt:new Date().toISOString()
 };

 await dbAdd(profile);

 activeTour=tour;
 cryptoKey=key;
 activeSalt=salt;
 data=[];
 standard=0.60;

 showApp();
}

async function login(tour,password){
 if(!crypto.subtle){
  throw new Error('Браузърът не поддържа необходимото криптиране.');
 }

 const profile=await dbGet(tour);

 if(!profile){
  throw new Error('Няма профил с този тур номер в локалната база на това приложение.');
 }

 if(profile.version!==3||!profile.salt||!profile.iv||!profile.ciphertext){
  throw new Error('Профилът е невалиден. Не създавай нов профил със същия номер, преди да проверим базата.');
 }

 const salt=base64ToBytes(profile.salt);
 const key=await deriveKey(password,salt);

 let result;
 try{
  result=await decryptData(key,profile);
 }catch(e){
  throw new Error('Грешен тур номер или парола.');
 }

 if(!result||!Array.isArray(result.records)){
  throw new Error('Записаните данни са невалидни.');
 }

 data=result.records;
 standard=Number(result.standardPrice);
 if(!Number.isFinite(standard)||standard<0)standard=0.60;

 activeTour=tour;
 cryptoKey=key;
 activeSalt=salt;

 showApp();
}

function logout(){
 activeTour=null;
 cryptoKey=null;
 activeSalt=null;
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
 const previous=[...data];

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
  $('message').textContent='Отчетът е записан успешно.';
  calc();
 }catch(e){
  data=previous;
  $('message').textContent='Записът не беше потвърден от базата. Данните в екрана са възстановени.';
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
  const previous=[...data];
  data=data.filter(x=>x.id!==r.id);
  try{
   await saveProfile();
   stats();
  }catch(err){
   data=previous;
   stats();
   alert('Не успях да запиша изтриването.');
  }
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

 const previous=standard;
 standard=p;
 $('price').value=p.toFixed(2);

 try{
  await saveProfile();
  calc();
  alert('Стандартната цена е запазена.');
 }catch(e){
  standard=previous;
  alert('Не успях да запиша цената.');
 }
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
   version:3,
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

  if(!Array.isArray(obj.records)){
   throw new Error('Невалиден архив.');
  }

  if(obj.tour&&obj.tour!==activeTour){
   throw new Error('Този архив е за друг тур номер.');
  }

  if(!confirm('Възстановяването ще замени текущите записи. Продължаваме ли?'))return;

  const previous=[...data];
  const oldPrice=standard;

  data=obj.records;
  standard=Number(obj.standardPrice);
  if(!Number.isFinite(standard)||standard<0)standard=0.60;

  try{
   await saveProfile();
   $('defaultPrice').value=standard;
   $('price').value=standard;
   stats();
   alert('Архивът е възстановен.');
  }catch(err){
   data=previous;
   standard=oldPrice;
   throw err;
  }
 }catch(err){
  alert(err.message||'Файлът не е валиден архив на Courier Tracker.');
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

// Отваряме локалната база преди да разрешим вход или регистрация.
$('loginForm').querySelectorAll('input,button').forEach(x=>x.disabled=true);
$('registerForm').querySelectorAll('input,button').forEach(x=>x.disabled=true);
showMessage('Зареждане на локалната база...',false);

openDatabase().then(database=>{
 db=database;
 $('loginForm').querySelectorAll('input,button').forEach(x=>x.disabled=false);
 $('registerForm').querySelectorAll('input,button').forEach(x=>x.disabled=false);
 showAuth('login');
}).catch(error=>{
 showMessage('Не успях да отворя локалната база: '+(error.message||'неизвестна грешка'));
});

})();
