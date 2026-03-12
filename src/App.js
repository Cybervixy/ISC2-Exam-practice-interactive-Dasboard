import React from 'react';
import ISC2Dashboard from './ISC2Dashboard';

// Mock storage API for browser environment
if (!window.storage) {
  window.storage = {
    async get(key) {
      const value = localStorage.getItem(key);
      return value ? { value } : null;
    },
    async set(key, value) {
      localStorage.setItem(key, value);
    },
    async delete(key) {
      localStorage.removeItem(key);
    }
  };
}

function App() {
  return (
    <div className="App">
      <ISC2Dashboard />
    </div>
  );
}

export default App;