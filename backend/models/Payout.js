
'use strict';

const mongoose = require('mongoose');
const { Schema } = mongoose;

const payoutSchema = new Schema(
  {
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      required: true,
      index: true
    },

    amount: {
      type: Number,
      required: true,
      min: 1,
      validate: {
        validator: Number.isSafeInteger,
        message: 'Payout amount must be a safe integer.'
      }
    },

    methodSnapshot: {
      methodType: {
        type: String,
        enum: ['BANK_TRANSFER', 'JAZZCASH', 'EASYPAISA'],
        required: true
      },
      accountTitle: {
        type: String,
        required: true,
        trim: true,
        maxlength: 120
      },
      accountNumber: {
        type: String,
        required: true,
        trim: true,
        maxlength: 100
      },
      bankName: {
        type: String,
        default: '',
        trim: true,
        maxlength: 120
      }
    },

    status: {
      type: String,
      enum: [
        'Pending',
        'Processing',
        'Paid',
        'Rejected',
        'Failed',
        'Cancelled'
      ],
      default: 'Pending',
      required: true
    },

    payoutReference: {
      type: String,
      default: '',
      trim: true,
      maxlength: 120
    },

    rejectionReason: {
      type: String,
      default: '',
      trim: true,
      maxlength: 300
    },

    processedBy: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },

    processedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    versionKey: true
  }
);

payoutSchema.index({ creatorId: 1, createdAt: -1 });
payoutSchema.index({ status: 1, createdAt: -1 });
payoutSchema.index({ creatorId: 1, status: 1 });

const Payout =
  mongoose.models.Payout ||
  mongoose.model('Payout', payoutSchema);

module.exports = Payout;
