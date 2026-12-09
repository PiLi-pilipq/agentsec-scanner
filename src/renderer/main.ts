import { createApp } from 'vue';
import App from './App.vue';
import './styles.css';

if (window.agentsec) document.documentElement.classList.add('desktop-shell');

createApp(App).mount('#app');
