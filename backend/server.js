const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const app = express();

app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/mydb')
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.log(err));

const Product = require('./models/Product');
const Order = require('./models/Order');
const User = require('./models/UserModels');
const AuditLog = require('./models/AuditLog');

app.get('/', (req, res) => {
  res.send('Backend chal raha hai');
});

// Categories - Products se hi banengi
app.get('/api/categories', async (req, res) => {
  try {
    const products = await Product.find();
    const cats = [...new Set(products.map(p => p.category).filter(Boolean))];
    res.json(cats.map(name => ({ name })));
  } catch (e) { res.json([]); }
});
app.get('/categories', async (req, res) => {
  try {
    const products = await Product.find();
    const cats = [...new Set(products.map(p => p.category).filter(Boolean))];
    res.json(cats.map(name => ({ name })));
  } catch (e) { res.json([]); }
});

// Products - dono raste /products aur /api/products
const getProducts = async (req, res) => { res.json(await Product.find()); };
app.get('/products', getProducts);
app.get('/api/products', getProducts);

app.post('/products', async (req, res) => {
  const p = await Product.create(req.body);
  await AuditLog.create({ action: 'Product Added', detail: p.name });
  res.json(p);
});
app.post('/api/products', async (req, res) => {
  const p = await Product.create(req.body);
  await AuditLog.create({ action: 'Product Added', detail: p.name });
  res.json(p);
});

// Orders
const getOrders = async (req, res) => { res.json(await Order.find()); };
app.get('/orders', getOrders);
app.get('/api/orders', getOrders);

const createOrder = async (req, res) => {
  const o = await Order.create(req.body);
  await AuditLog.create({ action: 'Order Placed', detail: 'Total ' + o.total });
  res.json(o);
};
app.post('/orders', createOrder);
app.post('/api/orders', createOrder);

// Users
app.post('/users', async (req, res) => {
  const u = await User.create(req.body);
  res.json(u);
});
app.post('/api/users', async (req, res) => {
  const u = await User.create(req.body);
  res.json(u);
});
app.get('/users', async (req, res) => { res.json(await User.find()); });
app.get('/api/users', async (req, res) => { res.json(await User.find()); });

const PORT = process.env.PORT || 5000;
if (require.main === module) {
  app.listen(PORT, () => console.log('Server ' + PORT + ' pe chal raha hai'));
}
module.exports = app;
