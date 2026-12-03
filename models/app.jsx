import { useEffect, useState } from 'react'
import { getProducts, addProduct, addOrder } from './services.js'
import './styles.css'

export default function App() {
  const [products, setProducts] = useState([]);
  const [name, setName] = useState('');
  const [price, setPrice] = useState('');
  const [stock, setStock] = useState('');

  async function load() {
    setProducts(await getProducts());
  }
  useEffect(() => { load() }, []);

  async function saveProduct() {
    await addProduct({ name, price: Number(price), stock: Number(stock) });
    setName(''); setPrice(''); setStock('');
    load();
  }

  async function buy(p) {
    await addOrder({ userId: 'user1', products: [{ name: p.name, price: p.price, qty: 1 }], total: p.price });
    alert('Order ho gaya!');
  }

  return (
    <div className="box">
      <h1>My Shop</h1>

      <input placeholder="Name" value={name} onChange={e => setName(e.target.value)} />
      <input placeholder="Price" value={price} onChange={e => setPrice(e.target.value)} />
      <input placeholder="Stock" value={stock} onChange={e => setStock(e.target.value)} />
      <button onClick={saveProduct}>Add Product</button>

      <hr />

      {products.map(p => (
        <div key={p._id} className="card">
          <b>{p.name}</b> - Rs {p.price} - Stock {p.stock}
          <button onClick={() => buy(p)}>Buy</button>
        </div>
      ))}
    </div>
  )
}
