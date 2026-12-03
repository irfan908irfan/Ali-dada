const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const app = express();

app.use(cors());
app.use(express.json());

// Atlas wala link yahan aaye ga, localhost Vercel pe nahi chalega
mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/mydb')
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.log(err));

const Product = require('./Product');
const Order = require('./Order');
const User = require('./UserModels');
const AuditLog = require('./AuditLog');

app.get('/', (req, res) => {
  res.send('Backend chal raha hai');
});

app.get('/products', async (req, res) => {
  res.json(await Product.find());
});

app.post('/products', async (req, res) => {
  const p = await Product.create(req.body);
  await AuditLog.create({ action: 'Product Added', detail: p.name });
  res.json(p);
});

app.get('/orders', async (req, res) => {
  res.json(await Order.find());
});

app.post('/orders', async (req, res) => {
  const o = await Order.create(req.body);
  await AuditLog.create({ action: 'Order Placed', detail: 'New Order' });
  res.json(o);
});

app.get('/audit', async (req, res) => {
  res.json(await AuditLog.find().sort({ createdAt: -1 }));
});

app.post('/login', async (req, res) => {
  const user = await User.findOne({ phone: req.body.phone, password: req.body.password });
  if (!user) return res.status(401).json({ message: 'Galat phone ya password' });
  res.json(user);
});

app.post('/register', async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log('Server running on ' + PORT));
