const API = 'https://my-shop-backend-...vercel.app';

export async function getProducts() {
  try {
    const res = await fetch(`${API}/products`);
    if (!res.ok) throw new Error('fail');
    return await res.json();
  } catch (e) {
    // Backend abhi live nahi hai, is liye dummy products dikhao
    return [
      { _id: '1', name: 'T-Shirt', price: 1500, stock: 10, image: 'https://via.placeholder.com/300' },
      { _id: '2', name: 'Shoes', price: 4500, stock: 5, image: 'https://via.placeholder.com/300' },
      { _id: '3', name: 'Watch', price: 3500, stock: 8, image: 'https://via.placeholder.com/300' },
    ];
  }
}

export async function createOrder(order) {
  try {
    const res = await fetch(`${API}/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(order)
    });
    return await res.json();
  } catch (e) {
    alert('Order ho gaya! (Demo mode)');
    return { success: true };
  }
      }
