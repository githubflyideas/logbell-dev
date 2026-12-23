  const rememberUser = document.getElementById('remember-user');
  if (rememberUser) {
    const user = document.getElementById('u');
    const stay = document.getElementById('stay');
    stay.checked = false;
    stay.disabled = location.protocol !== 'https:';
    const key = 'logbell.login.username';
    try {
      const saved = localStorage.getItem(key);
      rememberUser.checked = saved !== '';
      if (!user.value && saved) user.value = saved;
    } catch {}
    rememberUser.addEventListener('change', () => {
      try {
        if (rememberUser.checked) localStorage.removeItem(key);
        else localStorage.setItem(key, '');
      } catch {}
    });
    user.form.addEventListener('submit', () => {
      try { localStorage.setItem(key, rememberUser.checked ? user.value : ''); } catch {}
    });
  }
document.getElementById('f').onsubmit=async e=>{e.preventDefault();const err=document.getElementById('err'),go=document.getElementById('go');err.textContent='';go.disabled=true;
 try{const r=await fetch('/api/v1/login',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({remember:document.getElementById('stay').checked,user:document.getElementById('u').value,password:document.getElementById('p').value})});
  const d=await r.json();if(!r.ok)throw new Error(d.error&&d.error.message||r.status);location.href='/'}catch(x){err.textContent=x.message;go.disabled=false;document.getElementById('p').select()}};
