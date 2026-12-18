'use strict';

const mongoose = require('mongoose');
const { app, connectDB } = require('../backend/server');

module.exports = async (req, res) => {
  if (mongoose.connection.readyState !== 1) {
    await connectDB();
  }
  return app(req, res);
};
