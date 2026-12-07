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

const Product = require('./models/Product');
const Order = require('./models/Order');
const User = require('./models/UserModels');
const AuditLog = require('./models/AuditLog');

app.get('/', (req, res) => {
  res.send('Backend chal raha hai');
});

// Products
app.get('/products', async (req, res) => {
  res.json(await Product.find());
});

app.post('/products', async (req, res) => {
  const p = await Product.create(req.body);
  await AuditLog.create({ action: 'Product Added', detail: p.name });
  res.json(p);
});

// Orders
app.get('/orders', async (req, res) => {
  res.json(await Order.find());
});

app.post('/orders', async (req, res) => {
  const o = await Order.create(req.body);
  await AuditLog.create({ action: 'Order Placed', detail: 'Total ' + o.total });
  res.json(o);
});

// Users
app.post('/users', async (req, res) => {
  const u = await User.create(req.body);
  res.json(u);
});

app.get('/users', async (req, res) => {
  res.json(await User.find());
});
const PORT = process.env.PORT || 5000;
if (require.main === module) {
  app.listen(PORT, () => console.log('Server ' + PORT + ' pe chal raha hai'));
}
module.exports = app;
