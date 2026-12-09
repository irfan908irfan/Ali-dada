import { useState, useEffect } from 'react'
import { getProducts } from './services.js'

export default function App() {
  const [products, setProducts] = useState([])
  const [cart, setCart] = useState([])
  const [search, setSearch] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    getProducts().then((data) => {
      setProducts(Array.isArray(data) ? data : [])
      setLoading(false)
    })
  }, [])

  const filtered = products.filter(p =>
    (p.name || '').toLowerCase().includes(search.toLowerCase())
  )

  const total = cart.reduce((sum, item) => sum + (item.price || 0), 0)

  if (loading) return <div style={{padding: 40, textAlign: 'center'}}><h2>Ali Dada - Loading...</h2></div>

  return (
    <div className="container">
      <header>
        <h1>Ali Dada</h1>
        <p>Cart: {cart.length} items | Total: Rs {total}</p>
        <input
          placeholder="Search karo..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </header>

      <div className="grid">
        {filtered.map(p => (
          <div key={p._id || p.id} className="card">
            <img src={p.image} alt={p.name} />
            <h3>{p.name}</h3>
            <p>{p.category || 'General'}</p>
            <b>Rs {p.price}</b>
            <button onClick={() => setCart([...cart, p])}>Add to Cart</button>
          </div>
        ))}
      </div>

      {filtered.length === 0 && <p style={{textAlign:'center'}}>Koi product nahi mila</p>}

      {cart.length > 0 && (
        <button className="order-btn" onClick={() => { alert('Order ho gaya!'); setCart([]) }}>
          Order Karo - Rs {total}
        </button>
      )}
    </div>
  )
}
