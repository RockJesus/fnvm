import RFB from './novnc/core/rfb.js';
window.FNVM_RFB = RFB;
window.dispatchEvent(new Event('fnvm-rfb-ready'));
