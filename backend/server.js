const express = require('express');
const mongoose = require('mongoose');
const app = express();
app.use(express.json());

mongoose.connect('mongodb://localhost:27017/mydb');

const Product = require('./models/Product');
const Order = require('./models/Order');
const User = require('./models/UserModels');

app.get('/products', async (req, res) => {
  res.json(await Product.find());
});

app.post('/products', async (req, res) => {
  res.json(await Product.create(req.body));
});

app.get('/orders', async (req, res) => {
  res.json(await Order.find());
});

app.post('/orders', async (req, res) => {
  res.json(await Order.create(req.body));
});

app.listen(5000, () => console.log('Server running on 5000'));
