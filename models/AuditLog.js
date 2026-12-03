const mongoose = require('mongoose');

const auditSchema = new mongoose.Schema({
  action: String,
  user: String,
  date: { type: Date, default: Date.now }
});

module.exports = mongoose.model('AuditLog', auditSchema);
