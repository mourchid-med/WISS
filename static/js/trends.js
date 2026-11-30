const scoreCtx = document.getElementById('trendChart').getContext('2d');
const scoreChart = new Chart(scoreCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [{
            label: 'Score moyen',
            data: [],
            borderColor: '#2ee6b8',
            backgroundColor: 'rgba(46, 230, 184, 0.08)',
            fill: true,
            tension: 0.35,
            pointRadius: 0,
        }]
    },
    options: {
        responsive: true,
        scales: {
            y: { min: 0, max: 100, grid: { color: '#1a1e26' }, ticks: { color: '#5b6577' } },
            x: { grid: { color: '#1a1e26' }, ticks: { color: '#5b6577' } }
        },
        plugins: { legend: { display: false } }
    }
});

const anomalyCtx = document.getElementById('anomalyChart').getContext('2d');
const anomalyChart = new Chart(anomalyCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [{
            label: 'Anomalies',
            data: [],
            backgroundColor: '#f5455c',
            borderRadius: 4,
        }]
    },
    options: {
        responsive: true,
        scales: {
            y: { beginAtZero: true, grid: { color: '#1a1e26' }, ticks: { color: '#5b6577', stepSize: 1 } },
            x: { grid: { color: '#1a1e26' }, ticks: { color: '#5b6577' } }
        },
        plugins: { legend: { display: false } }
    }
});

function loadTrends() {
    fetch('/api/trends')
        .then(r => r.json())
        .then(data => {
            animateNumber(document.getElementById('stat-unique-ssids'), data.unique_ssids_count ?? 0);
            animateNumber(document.getElementById('stat-total-anomalies'), data.total_anomalies_logged ?? 0);

            const scores = data.scores || [];
            const avg = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 0;
            animateNumber(document.getElementById('stat-avg-score'), avg);

            scoreChart.data.labels = data.labels || [];
            scoreChart.data.datasets[0].data = scores;
            scoreChart.update();

            anomalyChart.data.labels = data.labels || [];
            anomalyChart.data.datasets[0].data = data.anomalies || [];
            anomalyChart.update();
        })
        .catch(() => {});
}

loadTrends();
setInterval(loadTrends, 10000);
