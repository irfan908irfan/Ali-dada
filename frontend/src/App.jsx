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
    { id: 'profile', label: '
