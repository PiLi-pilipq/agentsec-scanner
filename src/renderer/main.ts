import { createApp } from 'vue';
import App from './App.vue';
import './styles.css';

if (window.agentsec) {
  document.documentElement.classList.add('desktop-shell');
  if (/mac/i.test(navigator.platform || navigator.userAgent)) {
    document.documentElement.classList.add('platform-mac');
  }
}

createApp(App).mount('#app');
