// Simulate a public check followed by a loopback system lookup, without any
// external network connection. Used only by the stdio regression test.
const dns = require('node:dns');
const { Resolver } = require('node:dns/promises');
const net = require('node:net');
const original4 = Resolver.prototype.resolve4;
const original6 = Resolver.prototype.resolve6;
Resolver.prototype.resolve4 = function (host, ...args) {
  return host === 'rebind.test' ? Promise.resolve(['93.184.216.34']) : original4.call(this, host, ...args);
};
Resolver.prototype.resolve6 = function (host, ...args) {
  return host === 'rebind.test' ? Promise.resolve([]) : original6.call(this, host, ...args);
};
const originalLookup = dns.lookup;
dns.lookup = function (host, options, callback) {
  if (host !== 'rebind.test') return originalLookup.apply(this, arguments);
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  process.nextTick(() => (options.all ? callback(null, [{ address: '127.0.0.1', family: 4 }]) : callback(null, '127.0.0.1', 4)));
};
const originalConnect = net.connect;
net.connect = function (options, ...rest) {
  if (options && typeof options === 'object' && (options.host === 'rebind.test' || options.hostname === 'rebind.test')) {
    const lookup = options.lookup || dns.lookup;
    options.lookup = (host, lookupOptions, callback) =>
      lookup(host, lookupOptions, (error, address, family) => {
        const list = Array.isArray(address) ? address : [{ address, family }];
        if (!error && list.some((entry) => entry.address !== '127.0.0.1')) {
          const blocked = Object.assign(new Error('Test blocked external connection'), { code: 'ECONNREFUSED' });
          callback(blocked, lookupOptions.all ? [] : '', 0);
        } else callback(error, address, family);
      });
  }
  return originalConnect.call(this, options, ...rest);
};
