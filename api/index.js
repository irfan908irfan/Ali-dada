const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json());

let isConnected = false;
async function connectDB() {
  if (isConnected) return;
  if (!process.env.MONGO_URI) return;
  await mongoose.connect(process.env.MONGO_URI);
  isConnected = true;
}

app.get('/api', async (req, res) => {
  try {
    await connectDB();
    res.json({
      message: 'ALI DADA BAZAAR API Chal Rahi Hai!',
      db: isConnected ? 'Connected' : 'MONGO_URI Missing',
      time: new Date().toISOString()
    });
  } catch (e) {
    res.json({ message: 'API Chal Rahi Hai!', db: 'DB Error: ' + e.message });
  }
});

app.get('/api/products', async (req, res) => {
  try {
    await connectDB();
    if (!isConnected) return res.json([]);
    const products = await mongoose.connection.db.collection('products').find({}).limit(50).toArray();
    res.json(products);
  } catch (e) {
    res.json([]);
  }
});

app.get('/', (req, res) => {
  res.json({ message: 'ALI DADA BAZAAR API Chal Rahi Hai!' });
});

module.exports = app;
