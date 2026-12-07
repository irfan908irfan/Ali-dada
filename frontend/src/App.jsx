import { useState } from 'react'
import { getProducts } from './services.js'

export default function App() {
  const [products] = useState(getProducts())
  const [cart, setCart] = useState([])
  const [search, setSearch] = useState('')

  const filtered = products.filter(p =>
    p.name.toLowerCase().includes(search.toLowerCase())
  )

  const total = cart.reduce((sum, item) => sum + item.price, 0)

  return (
    <div className="container">
      <header>
        <h1>My Shop</h1>
        <p>Cart: {cart.length} items | Total: Rs {total}</p>
        <input
          placeholder="Search karo..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </header>

      <div className="grid">
        {filtered.map(p => (
          <div key={p.id} className="card">
            <img src={p.image} alt={p.name} />
            <h3>{p.name}</h3>
            <p>{p.category}</p>
            <b>Rs {p.price}</b>
            <button onClick={() => setCart([...cart, p])}>Add to Cart</button>
          </div>
        ))}
      </div>

      {cart.length > 0 && (
        <button className="order-btn" onClick={() => { alert('Order ho gaya!'); setCart([]) }}>
          Order Karo - Rs {total}
        </button>
      )}
    </div>
  )
}
