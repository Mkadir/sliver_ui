import '@testing-library/jest-dom'
// Must run before any module that reads localStorage at import time (i18n).
import './localStorageShim'
import '../i18n'

if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {}
}
