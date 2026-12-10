import React, { useState, useEffect } from 'react';

const PRODUCTS = [
  { id: 1, name: 'Ali Dada Special Chai', price: 250, oldPrice: 350, img: '🍵', cat: 'Chai', rating: 4.8 },
  { id: 2, name: 'Desi Ghee 1kg', price: 1800, oldPrice: 2100, img: '🧈', cat: 'Grocery', rating: 4.9 },
  { id: 3, name: 'Basmati Chawal 5kg', price: 1450, oldPrice: 1600, img: '🍚', cat: 'Grocery', rating: 4.7 },
  { id: 4, name: 'Kashmiri Chai Mix', price: 550, oldPrice: 650, img: '🫖', cat: 'Chai', rating: 4.6 },
  { id: 5, name: 'Shahi Biscuit Pack', price: 320, oldPrice: 400, img: '🍪', cat: 'Bakery', rating: 4.5 },
  { id: 6, name: 'Honey Pure 500g', price: 950, oldPrice: 1100, img: '🍯', cat: 'Grocery', rating: 4.8 },
];

export default function App() {
  const [page, setPage] = useState('home');
  const [cart, setCart] = useState([]);
  const [fav, setFav] = useState([]);
  const [orders, setOrders] = useState([]);
  const [search, setSearch] = useState('');
  const [user, setUser] = useState(null);
  const [showLogin, setShowLogin] = useState(false);
  const [name, setName] = useState('');
  const [phone, setPhone] = useState('');
  const [sidebar, setSidebar] = useState(false);

  useEffect(() => {
    const savedCart = JSON.parse(localStorage.getItem('dada_cart') || '[]');
    const savedFav = JSON.parse(localStorage.getItem('dada_fav') || '[]');
    const savedOrders = JSON.parse(localStorage.getItem('dada_orders') || '[]');
    const savedUser = JSON.parse(localStorage.getItem('dada_user') || 'null');
    setCart(savedCart); setFav(savedFav); setOrders(savedOrders); setUser(savedUser);
  }, []);

  useEffect(() => { localStorage.setItem('dada_cart', JSON.stringify(cart)); }, [cart]);
  useEffect(() => { localStorage.setItem('dada_fav', JSON.stringify(fav)); }, [fav]);
  useEffect(() => { localStorage.setItem('dada_orders', JSON.stringify(orders)); }, [orders]);

  const addToCart = (p) => {
    const ex = cart.find(i => i.id === p.id);
    if (ex) setCart(cart.map(i => i.id === p.id ? { ...i, qty: i.qty + 1 } : i));
    else setCart([...cart, { ...p, qty: 1 }]);
    alert(p.name + ' Cart me add ho gaya!');
  };

  const toggleFav = (p) => {
    if (fav.find(i => i.id === p.id)) setFav(fav.filter(i => i.id !== p.id));
    else setFav([...fav, p]);
  };

  const placeOrder = () => {
    if (cart.length === 0) return alert('Cart khali hai!');
    if (!user) { setShowLogin(true); return alert('Pehle Login karo!'); }
    const total = cart.reduce((s, i) => s + i.price * i.qty, 0);
    const newOrder = { id: 'ORD-' + Date.now().toString().slice(-6), items: [...cart], total, date: new Date().toLocaleDateString('ur-PK'), status: 'Pending' };
    setOrders([newOrder, ...orders]);
    setCart([]);
    setPage('orders');
    alert('Order ho gaya! Shukriya!');
  };

  const doLogin = () => {
    if (!name.trim() || !phone.trim()) return alert('Naam aur Phone likho!');
    const u = { name, phone };
    setUser(u); localStorage.setItem('dada_user', JSON.stringify(u));
    setShowLogin(false); alert('Welcome ' + name + '!');
  };

  const filtered = PRODUCTS.filter(p => p.name.toLowerCase().includes(search.toLowerCase()));

  const menu = [
    { id: 'home', label: '🏠 Home / Dukaan', icon: '🏠' },
    { id: 'orders', label: '📦 Mere Orders', icon: '📦' },
    { id: 'favorites', label: '❤️ Favorites', icon: '❤️' },
    { id: 'reviews', label: '⭐ Reviews', icon: '⭐' },
    { id: 'profile', label: '👤 Profile', icon: '👤' },
    { id: 'scanner', label: '📷 Scanner', icon: '📷' },
    { id: 'contact', label: '📞 Contact', icon: '📞' },
  ];

  const renderProduct = (p) => (
    <div key={p.id} style={styles.card}>
      <div style={styles.emoji}>{p.img}</div>
      <div style={{ fontSize: 11, color: '#888' }}>{p.cat} • ⭐ {p.rating}</div>
      <div style={{ fontWeight: 'bold', margin: '4px 0' }}>{p.name}</div>
      <div><span style={{ fontWeight: 'bold', color: '#673AB7' }}>Rs {p.price}</span> <span style={{ textDecoration: 'line-through', color: '#999', fontSize: 12 }}>Rs {p.oldPrice}</span></div>
      <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
        <button onClick={() => addToCart(p)} style={styles.addBtn}>Add to Cart</button>
        <button onClick={() => toggleFav(p)} style={{ ...styles.favBtn, background: fav.find(i => i.id === p.id) ? '#ff5252' : '#eee', color: fav.find(i => i.id === p.id) ? '#fff' : '#000' }}>{fav.find(i => i.id === p.id) ? '♥' : '♡'}</button>
      </div>
    </div>
  );

  return (
    <div style={styles.wrap}>
      {/* Header */}
      <div style={styles.header}>
        <button onClick={() => setSidebar(true)} style={styles.menuBtn}>☰</button>
        <div onClick={() => setPage('home')} style={{ cursor: 'pointer' }}>
          <div style={{ fontWeight: '900', fontSize: 20, lineHeight: 1 }}>ALI DADA</div>
          <div style={{ fontSize: 11, color: '#ddd' }}>Apni Dukaan • Karachi</div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <button onClick={() => setPage('favorites')} style={styles.iconBtn}>❤️ {fav.length}</button>
          <button onClick={() => setPage('cart')} style={styles.iconBtn}>🛒 {cart.reduce((s, i) => s + i.qty, 0)}</button>
          {user ? <button onClick={() => setPage('profile')} style={styles.loginBtn}>👤 {user.name.split(' ')[0]}</button> :
            <button onClick={() => setShowLogin(true)} style={styles.loginBtn}>Login / Signup</button>}
        </div>
      </div>

      {/* Sidebar */}
      {sidebar && (
        <div style={styles.overlay} onClick={() => setSidebar(false)}>
          <div style={styles.sidebar} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <b style={{ fontSize: 18 }}>ALI DADA</b>
              <button onClick={() => setSidebar(false)} style={styles.closeBtn}>✕</button>
            </div>
            <div style={{ fontSize: 12, color: '#666', marginBottom: 12 }}>{user ? `Assalam-o-Alaikum, ${user.name}` : 'Welcome Guest'}</div>
            {menu.map(m => (
              <div key={m.id} onClick={() => { setPage(m.id); setSidebar(false); }} style={{ ...styles.menuItem, background: page === m.id ? '#673AB7' : '#fff', color: page === m.id ? '#fff' : '#000' }}>{m.label}</div>
            ))}
            <div style={{ marginTop: 16, padding: 12, background: '#f3eaff', borderRadius: 10, fontSize: 13 }}>
              <b>🎉 Aaj ki Offer</b><br />Rs 1000+ order par FREE Delivery!
            </div>
            {user && <button onClick={() => { setUser(null); localStorage.removeItem('dada_user'); setSidebar(false); }} style={styles.logoutBtn}>Logout</button>}
          </div>
        </div>
      )}

      {/* Search */}
      {page === 'home' && (
        <div style={{ padding: '12px 16px 0' }}>
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="🔍 Kya chahiye? Chai, Ghee, Chawal..." style={styles.search} />
          <div style={styles.banner}>
            <div style={{ fontSize: 22, fontWeight: '900' }}>Ramzan Offer! 🌙</div>
            <div style={{ fontSize: 13 }}>Har cheez par 20% tak discount</div>
            <button onClick={() => setSearch('')} style={styles.bannerBtn}>Shop Now →</button>
          </div>
        </div>
      )}

      <div style={{ padding: 16 }}>
        {page === 'home' && (
          <>
            <h3 style={{ margin: '0 0 10px' }}>🔥 Best Sellers</h3>
            <div style={styles.grid}>{filtered.map(renderProduct)}</div>
            {filtered.length === 0 && <p>Kuch nahi mila, doosra naam likho.</p>}
          </>
        )}

        {page === 'cart' && (
          <>
            <h3>🛒 Cart ({cart.length})</h3>
            {cart.length === 0 ? <p>Cart khali hai. Home se add karo.</p> : <>
              {cart.map(i => (
                <div key={i.id} style={styles.cartRow}>
                  <span style={{ fontSize: 24 }}>{i.img}</span>
                  <div style={{ flex: 1 }}><b>{i.name}</b><br /><span>Rs {i.price} x {i.qty} = Rs {i.price * i.qty}</span></div>
                  <button onClick={() => setCart(cart.map(c => c.id === i.id ? { ...c, qty: c.qty + 1 } : c))}>+</button>
                  <button onClick={() => setCart(cart.map(c => c.id === i.id ? { ...c, qty: Math.max(1, c.qty - 1) } : c))}>-</button>
                  <button onClick={() => setCart(cart.filter(c => c.id !== i.id))}>🗑️</button>
                </div>
              ))}
              <div style={{ display: 'flex', justifyContent: 'space-between', fontWeight: 'bold', marginTop: 12, fontSize: 18 }}>
                <span>Total:</span><span>Rs {cart.reduce((s, i) => s + i.price * i.qty, 0)}</span>
              </div>
              <button onClick={placeOrder} style={styles.orderBtn}>✅ Order Place Karo (COD)</button>
            </>}
          </>
        )}

        {page === 'orders' && (
          <>
            <h3>📦 Mere Orders</h3>
            {orders.length === 0 ? <p>Abhi koi order nahi hai.</p> : orders.map(o => (
              <div key={o.id} style={styles.orderCard}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}><b>{o.id}</b><span style={styles.status}>{o.status}</span></div>
                <div style={{ fontSize: 13, color: '#666' }}>{o.date} • {o.items.map(i => i.name).join(', ')}</div>
                <div style={{ fontWeight: 'bold', marginTop: 6 }}>Total: Rs {o.total} (COD)</div>
              </div>
            ))}
          </>
        )}

        {page === 'favorites' && (
          <>
            <h3>❤️ Favorites</h3>
            {fav.length === 0 ? <p>Abhi koi favorite nahi. Dil ♥ dabao.</p> : <div style={styles.grid}>{fav.map(renderProduct)}</div>}
          </>
        )}

        {page === 'reviews' && (
          <>
            <h3>⭐ Reviews</h3>
            {PRODUCTS.map(p => (
              <div key={p.id} style={styles.orderCard}><b>{p.name}</b><div>⭐⭐⭐⭐⭐ {p.rating} - "Bohot acha product hai, Ali Dada zindabad!"</div><div style={{ fontSize: 12, color: '#888' }}>- Customer, Karachi</div></div>
            ))}
          </>
        )}

        {page === 'profile' && (
          <>
            <h3>👤 Profile</h3>
            {user ? (
              <div style={styles.orderCard}><b>{user.name}</b><br />Phone: {user.phone}<br />Orders: {orders.length} • Favorites: {fav.length}<br /><br /><button onClick={() => { setUser(null); localStorage.removeItem('dada_user'); }} style={styles.logoutBtn}>Logout</button></div>
            ) : <><p>Login nahi ho. Login karo.</p><button onClick={() => setShowLogin(true)} style={styles.orderBtn}>Login / Signup</button></>}
          </>
        )}

        {page === 'scanner' && (
          <>
            <h3>📷 Scanner</h3>
            <div style={{ border: '2px dashed #673AB7', borderRadius: 12, padding: 24, textAlign: 'center', background: '#f9f5ff' }}>
              <div style={{ fontSize: 48 }}>📷</div>
              <p>Product ka barcode scan karo</p>
              <button onClick={() => alert('Camera permission chahiye. Mobile me kholo, scanner khul jayega!')} style={styles.orderBtn}>Camera Kholo</button>
              <p style={{ fontSize: 12, color: '#888' }}>Note: Browser me camera ke liye HTTPS chahiye, Vercel pe chalega.</p>
            </div>
          </>
        )}

        {page === 'contact' && (
          <>
            <h3>📞 Contact</h3>
            <div style={styles.orderCard}><b>ALI DADA STORE</b><br />📍 Karachi, Sindh, Pakistan<br />📞 0300-1234567<br />📧 alidada@gmail.com<br />🕐 Subah 9 - Raat 11<br /><br /><button onClick={() => alert('WhatsApp khul raha hai...')} style={{ ...styles.orderBtn, background: '#25D366' }}>💬 WhatsApp Karo</button></div>
          </>
        )}
      </div>

      {/* Login Popup */}
      {showLogin && (
        <div style={styles.overlay}>
          <div style={styles.loginBox}>
            <div style={{ display: 'flex', justifyContent: 'space-between' }}><h3 style={{ margin: 0 }}>Login / Signup</h3><button onClick={() => setShowLogin(false)}>✕</button></div>
            <p style={{ fontSize: 13, color: '#666' }}>Naam aur Phone likho, bas ho gaya!</p>
            <input value={name} onChange={e => setName(e.target.value)} placeholder="Apna Naam" style={styles.input} />
            <input value={phone} onChange={e => setPhone(e.target.value)} placeholder="Phone: 0300-1234567" style={styles.input} />
            <button onClick={doLogin} style={styles.orderBtn}>✅ Login Karo</button>
          </div>
        </div>
      )}
    </div>
  );
}

const styles = {
  wrap: { fontFamily: 'system-ui, Arial', background: '#f6f6f6', minHeight: '100vh', maxWidth: 480, margin: '0 auto', paddingBottom: 40 },
  header: { background: '#673AB7', color: '#fff', padding: '12px 14px', display: 'flex', alignItems: 'center', gap: 10, position: 'sticky', top: 0, zIndex: 10 },
  menuBtn: { background: 'rgba(255,255,255,0.2)', border: 'none', color: '#fff', fontSize: 20, borderRadius: 8, padding: '4px 10px', cursor: 'pointer' },
  iconBtn: { background: '#fff', border: 'none', borderRadius: 20, padding: '6px 10px', cursor: 'pointer', fontWeight: 'bold' },
  loginBtn: { background: '#FFC107', border: 'none', borderRadius: 20, padding: '7px 12px', cursor: 'pointer', fontWeight: 'bold' },
  overlay: { position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)', zIndex: 50, display: 'flex' },
  sidebar: { background: '#fff', width: 280, padding: 16, height: '100%', overflowY: 'auto' },
  closeBtn: { border: 'none', background: '#eee', borderRadius: 20, padding: '5px 10px', cursor: 'pointer' },
  menuItem: { padding: '11px 12px', borderRadius: 10, marginBottom: 6, cursor: 'pointer', fontWeight: '600' },
  logoutBtn: { background: '#ff5252', color: '#fff', border: 'none', padding: '10px', borderRadius: 10, width: '100%', marginTop: 12, cursor: 'pointer', fontWeight: 'bold' },
  search: { width: '100%', padding: 12, borderRadius: 12, border: '1px solid #ddd', fontSize: 14, boxSizing: 'border-box' },
  banner: { background: 'linear-gradient(135deg,#673AB7,#9C27B0)', color: '#fff', borderRadius: 14, padding: 16, marginTop: 12 },
  bannerBtn: { background: '#FFC107', border: 'none', padding: '8px 14px', borderRadius: 20, fontWeight: 'bold', marginTop: 10, cursor: 'pointer' },
  grid: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 },
  card: { background: '#fff', borderRadius: 12, padding: 12, boxShadow: '0 1px 4px rgba(0,0,0,0.06)' },
  emoji: { fontSize: 36, textAlign: 'center', background: '#f3eaff', borderRadius: 10, padding: 10, marginBottom: 8 },
  addBtn: { background: '#673AB7', color: '#fff', border: 'none', padding: '7px 10px', borderRadius: 8, flex: 1, cursor: 'pointer', fontWeight: 'bold', fontSize: 12 },
  favBtn: { border: 'none', borderRadius: 8, padding: '7px 10px', cursor: 'pointer' },
  cartRow: { background: '#fff', padding: 10, borderRadius: 10, marginBottom: 8, display: 'flex', gap: 8, alignItems: 'center' },
  orderBtn: { background: '#673AB7', color: '#fff', border: 'none', padding: '12px', borderRadius: 12, width: '100%', marginTop: 12, cursor: 'pointer', fontWeight: 'bold', fontSize: 15 },
  orderCard: { background: '#fff', padding: 14, borderRadius: 12, marginBottom: 10 },
  status: { background: '#FFF3CD', padding: '3px 10px', borderRadius: 20, fontSize: 12 },
  loginBox: { background: '#fff', margin: 'auto', padding: 20, borderRadius: 16, width: '90%', maxWidth: 360 },
  input: { width: '100%', padding: 11, borderRadius: 10, border: '1px solid #ddd', marginBottom: 10, boxSizing: 'border-box', fontSize: 14 },
};
