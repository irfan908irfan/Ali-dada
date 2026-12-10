import { useState } from "react";

const STORES = [
  { id: 1, name: "ALI DADA", owner: "M. Irfan", cat: "Kirana & Ghar", rating: 4.9, sales: "2.3k", img: "🛒", color: "#ff6b00", desc: "Desi Ghee, Chai, Chawal - Asli desi saman" },
  { id: 2, name: "TechCraft", owner: "Ahmed Raza", cat: "Mobile & Tech", rating: 4.8, sales: "1.8k", img: "📱", color: "#2563eb", desc: "Mobile covers, chargers, earphones" },
  { id: 3, name: "Fashion Hub", owner: "Ayesha Khan", cat: "Kapray & Fashion", rating: 4.7, sales: "3.1k", img: "👗", color: "#ec4899", desc: "Ladies suits, kurtis, dupattay" },
  { id: 4, name: "ArtZone", owner: "Bilal Ahmed", cat: "Art & Handmade", rating: 4.9, sales: "950", img: "🎨", color: "#7c3aed", desc: "Handmade paintings, calligraphy" },
  { id: 5, name: "Home Essentials", owner: "Fatima Ali", cat: "Ghar ka Saman", rating: 4.6, sales: "1.2k", img: "🏠", color: "#059669", desc: "Bartan, bed sheets, decoration" },
  { id: 6, name: "Desi Foods", owner: "Ustad Ghaffar", cat: "Khanay Peenay", rating: 5.0, sales: "4.5k", img: "🍯", color: "#d97706", desc: "Shehed, achar, desi murabba" },
];

const PRODUCTS = [
  { id: 1, storeId: 1, name: "Ali Dada Special Chai", price: 250, old: 350, img: "🍵", tag: "Best Seller" },
  { id: 2, storeId: 1, name: "Desi Ghee 1kg", price: 1800, old: 2200, img: "🧈", tag: "Ramzan Offer" },
  { id: 3, storeId: 1, name: "Basmati Chawal 5kg", price: 1450, old: 1700, img: "🍚", tag: "New" },
  { id: 4, storeId: 2, name: "Wireless Earphones", price: 1499, old: 2500, img: "🎧", tag: "Hot" },
  { id: 5, storeId: 2, name: "Fast Charger 25W", price: 999, old: 1500, img: "🔌", tag: "New" },
  { id: 6, storeId: 3, name: "Ladies Lawn Suit", price: 2200, old: 3200, img: "👗", tag: "Eid Collection" },
  { id: 7, storeId: 3, name: "Men Kurta", price: 1800, old: 2400, img: "👕", tag: "New" },
  { id: 8, storeId: 4, name: "Handmade Painting", price: 3500, old: 5000, img: "🖼️", tag: "Unique" },
  { id: 9, storeId: 5, name: "Bed Sheet Double", price: 1650, old: 2200, img: "🛏️", tag: "Best Seller" },
  { id: 10, storeId: 6, name: "Khalis Shehed 1kg", price: 1950, old: 2600, img: "🍯", tag: "Khalis" },
  { id: 11, storeId: 6, name: "Mix Achar 1kg", price: 650, old: 850, img: "🥒", tag: "Desi" },
  { id: 12, storeId: 2, name: "Mobile Cover", price: 450, old: 700, img: "📱", tag: "New" },
];

export default function App() {
  const [view, setView] = useState("home");
  const [activeStore, setActiveStore] = useState(null);
  const [cart, setCart] = useState([]);
  const [showCart, setShowCart] = useState(false);
  const [showCheckout, setShowCheckout] = useState(false);
  const [search, setSearch] = useState("");
  const [pay, setPay] = useState("COD");

  const addToCart = (p) => setCart([...cart, p]);
  const total = cart.reduce((s, p) => s + p.price, 0);
  const storeProducts = activeStore ? PRODUCTS.filter(p => p.storeId === activeStore.id) : PRODUCTS;
  const filteredStores = STORES.filter(s => s.name.toLowerCase().includes(search.toLowerCase()) || s.cat.toLowerCase().includes(search.toLowerCase()));

  const openStore = (s) => { setActiveStore(s); setView("store"); window.scrollTo(0, 0); };

  return (
    <div style={{ fontFamily: "system-ui", background: "#f8f9fa", minHeight: "100vh" }}>
      {/* HEADER */}
      <div style={{ background: "#111827", color: "#fff", padding: "12px 16px", position: "sticky", top: 0, zIndex: 10 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", maxWidth: 1100, margin: "0 auto" }}>
          <div onClick={() => setView("home")} style={{ cursor: "pointer", fontWeight: 800, fontSize: 20 }}>🛍️ <span style={{ color: "#ff6b00" }}>ALI DADA</span> BAZAAR</div>
          <div style={{ display: "flex", gap: 10 }}>
            <button onClick={() => setShowCart(true)} style={{ background: "#ff6b00", color: "#fff", border: "none", padding: "8px 14px", borderRadius: 20, fontWeight: 700 }}>🛒 Cart ({cart.length})</button>
          </div>
        </div>
        <div style={{ maxWidth: 1100, margin: "12px auto 0" }}>
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="🔍 Bazaar me dhoondo - Chai, Ghee, Suit, Mobile..." style={{ width: "100%", padding: "11px 14px", borderRadius: 12, border: "none", fontSize: 14 }} />
        </div>
      </div>

      {view === "home" && (
        <div style={{ maxWidth: 1100, margin: "0 auto", padding: "16px" }}>
          <div style={{ background: "linear-gradient(135deg,#ff6b00,#ff9a3d)", color: "#fff", borderRadius: 18, padding: 22 }}>
            <h1 style={{ margin: 0, fontSize: 26 }}>Discover Unique Creations<br />from Amazing Creators ✨</h1>
            <p style={{ opacity: 0.9 }}>Sab Dukaanain Ek Jagah - Kirana, Fashion, Tech, Food</p>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}><span style={{ background: "rgba(255,255,255,.25)", padding: "6px 12px", borderRadius: 20 }}>🔥 Ramzan Offer</span><span style={{ background: "rgba(255,255,255,.25)", padding: "6px 12px", borderRadius: 20 }}>🚚 Free Delivery 2000+</span><span style={{ background: "rgba(255,255,255,.25)", padding: "6px 12px", borderRadius: 20 }}>💰 COD Available</span></div>
          </div>

          <h2 style={{ margin: "22px 0 12px" }}>🏆 Top Creator Stores</h2>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(160px,1fr))", gap: 12 }}>
            {filteredStores.map(s => (
              <div key={s.id} onClick={() => openStore(s)} style={{ background: "#fff", borderRadius: 16, padding: 14, cursor: "pointer", textAlign: "center", boxShadow: "0 2px 10px rgba(0,0,0,.06)" }}>
                <div style={{ fontSize: 38 }}>{s.img}</div>
                <div style={{ fontWeight: 800 }}>{s.name}</div>
                <div style={{ fontSize: 12, color: "#666" }}>{s.cat}</div>
                <div style={{ fontSize: 12, marginTop: 4 }}>⭐ {s.rating} • {s.sales} sales</div>
                <div style={{ background: s.color, color: "#fff", padding: "6px", borderRadius: 8, marginTop: 8, fontSize: 12, fontWeight: 700 }}>Visit Store →</div>
              </div>
            ))}
          </div>

          <h2 style={{ margin: "22px 0 12px" }}>🔥 Trending Products - Pooray Bazaar Se</h2>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(160px,1fr))", gap: 12 }}>
            {PRODUCTS.map(p => {
              const st = STORES.find(s => s.id === p.storeId);
              return (
                <div key={p.id} style={{ background: "#fff", borderRadius: 16, overflow: "hidden", boxShadow: "0 2px 10px rgba(0,0,0,.06)" }}>
                  <div style={{ fontSize: 42, textAlign: "center", padding: "14px 0", background: "#fff7ed" }}>{p.img}<div style={{ fontSize: 11, background: "#ff6b00", color: "#fff", display: "inline-block", padding: "2px 8px", borderRadius: 10 }}>{p.tag}</div></div>
                  <div style={{ padding: 10 }}>
                    <div style={{ fontSize: 11, color: "#ff6b00", fontWeight: 700 }}>{st?.name}</div>
                    <div style={{ fontWeight: 700, fontSize: 13, minHeight: 32 }}>{p.name}</div>
                    <div><b>Rs {p.price}</b> <s style={{ color: "#999", fontSize: 12 }}>Rs {p.old}</s></div>
                    <button onClick={() => addToCart(p)} style={{ width: "100%", background: "#111827", color: "#fff", border: "none", padding: "8px", borderRadius: 8, marginTop: 6, fontWeight: 700 }}>Add to Cart</button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {view === "store" && activeStore && (
        <div style={{ maxWidth: 1100, margin: "0 auto", padding: 16 }}>
          <button onClick={() => setView("home")} style={{ border: "none", background: "#fff", padding: "8px 12px", borderRadius: 8 }}>← Back to Bazaar</button>
          <div style={{ background: activeStore.color, color: "#fff", borderRadius: 18, padding: 20, marginTop: 12, display: "flex", gap: 14, alignItems: "center" }}>
            <div style={{ fontSize: 56 }}>{activeStore.img}</div>
            <div><h2 style={{ margin: 0 }}>{activeStore.name}</h2><p style={{ margin: "4px 0", opacity: 0.9 }}>{activeStore.desc}</p><span>⭐ {activeStore.rating} • {activeStore.sales} sales • Owner: {activeStore.owner}</span></div>
          </div>
          <h3 style={{ marginTop: 18 }}>Products from {activeStore.name}</h3>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(160px,1fr))", gap: 12 }}>
            {storeProducts.map(p => (
              <div key={p.id} style={{ background: "#fff", borderRadius: 16, padding: 12, textAlign: "center" }}>
                <div style={{ fontSize: 44 }}>{p.img}</div>
                <div style={{ fontWeight: 700 }}>{p.name}</div>
                <div><b>Rs {p.price}</b> <s style={{ color: "#999" }}>Rs {p.old}</s></div>
                <button onClick={() => addToCart(p)} style={{ width: "100%", background: "#ff6b00", color: "#fff", border: "none", padding: "8px", borderRadius: 8, marginTop: 6, fontWeight: 700 }}>Add to Cart</button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* CART */}
      {showCart && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,.5)", display: "flex", justifyContent: "flex-end", zIndex: 20 }}>
          <div style={{ background: "#fff", width: 360, maxWidth: "90%", padding: 18, overflowY: "auto" }}>
            <div style={{ display: "flex", justifyContent: "space-between" }}><h3>🛒 Cart ({cart.length})</h3><button onClick={() => setShowCart(false)}>✕</button></div>
            {cart.length === 0 ? <p>Cart khaali hai, Bazaar se kuch lo!</p> : cart.map((p, i) => <div key={i} style={{ display: "flex", justifyContent: "space-between", padding: "8px 0", borderBottom: "1px solid #eee" }}><span>{p.img} {p.name}</span><b>Rs {p.price}</b></div>)}
            <h3>Total: Rs {total}</h3>
            <p style={{ fontSize: 13, color: "#059669" }}>{total >= 2000 ? "✅ Free Delivery!" : `Free Delivery ke liye Rs ${2000 - total} aur lo`}</p>
            <button onClick={() => { setShowCart(false); setShowCheckout(true); }} style={{ width: "100%", background: "#ff6b00", color: "#fff", border: "none", padding: "12px", borderRadius: 10, fontWeight: 800 }}>Checkout →</button>
          </div>
        </div>
      )}

      {/* CHECKOUT */}
      {showCheckout && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,.5)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 30, padding: 16 }}>
          <div style={{ background: "#fff", borderRadius: 16, padding: 20, width: 400, maxWidth: "100%" }}>
            <h3>Checkout - ALI DADA BAZAAR</h3>
            <p>Total: <b>Rs {total}</b></p>
            <label>Naam</label><input placeholder="Apna naam" style={{ width: "100%", padding: 10, margin: "4px 0 10px", borderRadius: 8, border: "1px solid #ddd" }} />
            <label>Phone</label><input placeholder="03XXXXXXXXX" style={{ width: "100%", padding: 10, margin: "4px 0 10px", borderRadius: 8, border: "1px solid #ddd" }} />
            <label>Address</label><input placeholder="Ghar ka address, Bahawalpur" style={{ width: "100%", padding: 10, margin: "4px 0 10px", borderRadius: 8, border: "1px solid #ddd" }} />
            <p><b>Payment:</b></p>
            {["COD", "JAZZCASH", "EASYPAISA"].map(m => <label key={m} style={{ display: "block", padding: "8px", border: pay === m ? "2px solid #ff6b00" : "1px solid #ddd", borderRadius: 8, marginBottom: 6 }}><input type="radio" checked={pay === m} onChange={() => setPay(m)} /> {m === "COD" ? "💵 Cash on Delivery" : m === "JAZZCASH" ? "📱 JazzCash" : "📱 EasyPaisa"}</label>)}
            <button onClick={() => { alert("Shukriya! Order mil gaya! " + pay + " se Rs " + total); setCart([]); setShowCheckout(false); setView("home"); }} style={{ width: "100%", background: "#059669", color: "#fff", border: "none", padding: "12px", borderRadius: 10, fontWeight: 800, marginTop: 8 }}>Place Order - Rs {total}</button>
            <button onClick={() => setShowCheckout(false)} style={{ width: "100%", marginTop: 8, padding: 10, borderRadius: 10 }}>Cancel</button>
          </div>
        </div>
      )}

      <div style={{ textAlign: "center", padding: 20, color: "#666", fontSize: 13 }}>ALI DADA BAZAAR • Bahawalpur • JazzCash | EasyPaisa | COD • Creator Wallet | Admin Dashboard</div>
    </div>
  );
   }
