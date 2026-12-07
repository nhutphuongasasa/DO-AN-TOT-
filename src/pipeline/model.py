# src/pipeline/model.py
import torch.nn as nn
import torch.nn.functional as F

class Enc(nn.Module):
    def __init__(self):
        super().__init__()
        self.lstm1 = nn.LSTM(2, 128, batch_first=True, bidirectional=True)
        self.ln1 = nn.LayerNorm(256)
        self.lstm2 = nn.LSTM(256, 64, batch_first=True, bidirectional=True)
        self.ln2 = nn.LayerNorm(128)
        self.drop = nn.Dropout(0.1)
        self.fc = nn.Linear(128, 64)
        
    def forward(self, x):
        o,_ = self.lstm1(x); o = self.ln1(o)
        o,_ = self.lstm2(o); o = self.ln2(o)[:, -1, :]
        o = self.drop(o); return F.normalize(self.fc(o), dim=1)