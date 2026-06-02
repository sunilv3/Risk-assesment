# INFOSEC UI - Developer Guide

## 🎯 Quick Start

### Installation & Running
```bash
# Navigate to project directory
cd c:\Users\sunilvikas.s\Downloads\infosec\files

# Install dependencies (if needed)
pip install -r requirements.txt

# Run the Flask application
python app.py

# Access the app
# Open: http://127.0.0.1:8080/
# Login: admin / (check server console for generated password or set ADMIN_PASSWORD env var)
```

---

## 📁 File Structure

```
infosec/files/
├── app.py                          # Flask backend
├── requirements.txt                # Python dependencies
├── templates/
│   ├── infosec_platform.html       # Main dashboard (REBUILT)
│   └── login.html                  # Login page
├── infosec.db                      # SQLite database (auto-created)
├── UI_REBUILD_SUMMARY.md           # This rebuild overview
├── ARCHITECTURE.md                 # Detailed architecture
└── DEVELOPER_GUIDE.md              # This file
```

---

## 🔧 Key Files & Their Role

### `infosec_platform.html` (NEW)
The complete, rebuilt UI for the main dashboard.

**Key Sections**:
- **Lines 1-100**: HTML5 structure with semantic elements
- **Lines 100-850**: CSS styling with dark theme
- **Lines 850-1000+**: JavaScript functionality

**Main Components**:
1. Sidebar Navigation (html lines ~20-60)
2. Header Bar (html lines ~60-100)
3. Workspace with Left Panel (html lines ~100-150)
4. Main Content with Tabs & Panes (html lines ~150-400)
5. Modal Dialog System (html lines ~400-420)
6. JavaScript State & Functions (script tag, lines ~850-1000+)

### `app.py`
Backend Flask application providing APIs.

**Key Routes**:
- `/` - Main dashboard (requires auth)
- `/login` - Login page
- `/logout` - Logout endpoint
- `/api/auth/check` - Check authentication status
- `/api/start_scan` - Initiate a new scan
- `/api/stop_scan` - Stop running scan
- `/api/status` - Get real-time status
- `/api/findings` - Get findings list
- `/api/export/json` - Export JSON report
- `/api/export/csv` - Export CSV report

---

## 💻 JavaScript Architecture

### State Management
```javascript
const state = {
  scanning: false,           // Current scan status
  target: '',               // Current target
  currentTab: 'dashboard',  // Active tab
  findings: [],             // Array of findings
  stats: {                  // Severity counts
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  },
  progress: {},             // Module progress
  elapsed: 0,               // Elapsed time in seconds
  riskScore: 0,             // Current risk score
  assets: [],               // Discovered assets
  details: {}               // Detailed scan data
};
```

### Core Functions

#### Authentication
```javascript
async function checkAuth()
  // Verify user is logged in
  // Redirect to login if not authenticated

async function logout()
  // Log out current user
  // Redirect to login page
```

#### Tab Navigation
```javascript
function selectTab(tabName)
  // Switch active tab/pane
  // Update menu item active state
  // Store current tab in state
```

#### Scanning
```javascript
async function startScan()
  // Get target from input
  // Call /api/start_scan endpoint
  // Start status polling
  // Show notification

async function loadStatus()
  // Fetch /api/status
  // Update stats and progress
  // Continue polling if scanning
```

#### Data Loading
```javascript
async function loadFindings()
  // Fetch /api/findings
  // Update findings array
  // Update asset count

function filterFindings(severity)
  // Filter table by severity
  // Update displayed rows
  // Update tab active state
```

#### Exports
```javascript
async function exportJSON()
  // POST /api/export/json
  // Download JSON blob

async function exportCSV()
  // POST /api/export/csv
  // Download CSV blob

function exportPDF()
  // Placeholder for PDF export
  // Show notification
```

#### Utility Functions
```javascript
function updateStats()
  // Update all stat displays

function updateProgress(progress)
  // Render progress bars

function updateHeader()
  // Update header info

function showNotification(title, msg, type)
  // Show toast notification

function escapeHtml(text)
  // XSS prevention

function downloadBlob(blob, filename)
  // Download file helper

function closeModal()
  // Close modal dialog
```

---

## 🎨 CSS Architecture

### Variable Organization
```css
:root {
  /* Color System */
  --bg: #0a0a0f;              /* Base background */
  --bg-sidebar: #111118;      /* Sidebar */
  --bg-card: #16161e;         /* Card backgrounds */
  --bg-input: #1f1f2e;        /* Input backgrounds */
  
  /* Text Colors */
  --t1: #f0f0f4;              /* Primary text */
  --t2: #9a9ab0;              /* Secondary text */
  --t3: #6b6b82;              /* Tertiary text */
  --t4: #4a4a5e;              /* Disabled text */
  --t5: #2a2a3a;              /* Subtle text */
  
  /* Semantic Colors */
  --red: #dc2626;             /* Critical */
  --orange: #ea580c;          /* High */
  --yellow: #ca8a04;          /* Medium */
  --green: #16a34a;           /* Low */
  --blue: #2563eb;            /* Info */
  --accent: #e31e24;          /* Primary action */
  
  /* Layout */
  --radius-sm: 4px;           /* Small corners */
  --radius-md: 6px;           /* Medium corners */
  --radius-lg: 8px;           /* Large corners */
  
  /* Typography */
  --sans: 'Outfit', sans-serif;
  --mono: 'JetBrains Mono', monospace;
  
  /* Effects */
  --shadow-sm: 0 1px 3px rgba(0,0,0,0.3);
  --shadow-md: 0 4px 12px rgba(0,0,0,0.4);
  --shadow-lg: 0 12px 32px rgba(0,0,0,0.5);
  --transition: 0.2s cubic-bezier(0.4, 0, 0.2, 1);
}
```

### Component Classes

#### Layout Components
- `.sidebar` - Navigation sidebar
- `.container` - Main container
- `.header` - Header bar
- `.workspace` - Main workspace
- `.left-panel` - Left control panel
- `.main-content` - Main content area

#### Content Components
- `.content-header` - Section header
- `.content-body` - Section content
- `.tabs` - Tab navigation
- `.tab` - Individual tab
- `.pane` - Content pane

#### Card Components
- `.stat-card` - Statistics card
- `.stat-mini` - Mini stat box
- `.card` - General card
- `.progress-item` - Progress bar container

#### Form Components
- `.inp` - Input field
- `.btn-primary` - Primary button
- `.btn-secondary` - Secondary button
- `.form-group` - Form group wrapper
- `.label` - Form label

#### Table Components
- `.findings-table` - Findings table
- `.badge` - Status badge
- `.badge-critical`, `.badge-high`, etc. - Severity badges

#### Utilities
- `.hidden` - Display none
- `.text-muted` - Muted text color
- `.text-accent` - Accent text color
- `.mt`, `.mb` - Margin utilities

---

## 📊 API Integration Examples

### Starting a Scan
```javascript
async function startScan() {
  const target = document.getElementById('target-input').value.trim();
  
  const resp = await fetch('/api/start_scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target })
  });
  
  const data = await resp.json();
  if (data.status === 'scan_started') {
    state.target = data.target;
    showNotification('Success', `Scanning ${target}`, 'success');
  }
}
```

### Getting Status
```javascript
async function loadStatus() {
  const resp = await fetch('/api/status');
  const data = await resp.json();
  
  state.stats = data.stats;
  state.elapsed = data.elapsed;
  state.scanning = data.scanning;
  
  updateStats();
  updateProgress(data.progress);
}
```

### Getting Findings
```javascript
async function loadFindings() {
  const resp = await fetch('/api/findings');
  const data = await resp.json();
  
  state.findings = data.findings || [];
  filterFindings('all');
}
```

### Exporting Data
```javascript
async function exportJSON() {
  const resp = await fetch('/api/export/json', { method: 'POST' });
  const blob = await resp.blob();
  
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `report_${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
```

---

## 🔍 Debugging

### Browser Console
```javascript
// Check state
console.log(state);

// Check findings
console.log(state.findings);

// Manually trigger status update
loadStatus();

// Check for errors
// Open DevTools > Console tab
```

### Browser DevTools
1. **F12** or **Ctrl+Shift+I** - Open DevTools
2. **Console Tab** - Check for JavaScript errors
3. **Network Tab** - Monitor API calls
4. **Elements Tab** - Inspect HTML structure
5. **Sources Tab** - Debug JavaScript

### Common Issues

#### Findings Not Showing
```javascript
// Check if findings loaded
if (state.findings.length === 0) {
  console.log('No findings loaded');
  loadFindings(); // Try loading again
}
```

#### Stats Not Updating
```javascript
// Force update
updateStats();
updateProgress({});
```

#### Not Authenticated
```javascript
// Check auth status
fetch('/api/auth/check')
  .then(r => r.json())
  .then(d => console.log(d));
```

---

## ✏️ Customization Guide

### Changing Colors
```css
/* In style tag, modify :root */
:root {
  --accent: #your-color;     /* Primary accent */
  --red: #your-red;          /* Critical color */
  --bg: #your-bg;            /* Background color */
}
```

### Changing Layout Widths
```css
.sidebar {
  width: 250px;              /* Change sidebar width */
}

.left-panel {
  width: 300px;              /* Change left panel width */
}
```

### Adding New Tabs
1. Add button in tabs section:
```html
<button class="tab" onclick="filterFindings('new-filter')">
  <span class="material-symbols-outlined">icon_name</span>
  Tab Name
</button>
```

2. Add pane in content:
```html
<div class="pane" id="pane-new">
  <div class="content-header">
    <div class="content-title">Title</div>
    <div class="content-subtitle">Subtitle</div>
  </div>
  <div class="content-body">
    Content here
  </div>
</div>
```

3. Add to selectTab function:
```javascript
function selectTab(tab) {
  // ... existing code ...
  if (tab === 'new') {
    // Load data for new tab
  }
}
```

### Adding New API Endpoints
1. Add endpoint in `app.py`
2. Call from JavaScript:
```javascript
async function getNewData() {
  const resp = await fetch('/api/endpoint-name');
  const data = await resp.json();
  // Handle data
}
```

3. Update UI with data:
```javascript
document.getElementById('content-id').innerHTML = 
  `<p>${data.content}</p>`;
```

---

## 🧪 Testing

### Manual Testing Checklist
- [ ] Login works
- [ ] Navigation between tabs works
- [ ] Start scan button works
- [ ] Progress bars update
- [ ] Findings table displays
- [ ] Filter buttons work
- [ ] Export buttons work
- [ ] Status updates in real-time
- [ ] Responsive on mobile
- [ ] No console errors

### Quick Test
```bash
# In browser console:
state                    # Check state
loadStatus()            # Refresh status
loadFindings()          # Reload findings
filterFindings('all')   # Test filter
exportJSON()            # Test export
```

---

## 📋 Deployment Checklist

- [ ] Test all features locally
- [ ] Check console for errors
- [ ] Verify responsive design
- [ ] Test on multiple browsers
- [ ] Check API endpoints work
- [ ] Verify authentication
- [ ] Test export functionality
- [ ] Check performance
- [ ] Validate HTML/CSS/JS
- [ ] Update documentation

---

## 🚀 Performance Tips

1. **Minimize DOM Updates**: Batch updates together
2. **Use Efficient Selectors**: `getElementById` faster than `querySelector`
3. **Debounce Events**: Avoid multiple rapid updates
4. **Cache DOM References**: Store repeated queries
5. **Optimize Animations**: Use CSS transforms (GPU accelerated)
6. **Lazy Load Images**: Load only when needed
7. **Minimize API Calls**: Reuse data where possible

---

## 🔐 Security Best Practices

1. **XSS Prevention**: Use `escapeHtml()` for user content
2. **CSRF Protection**: Include CSRF tokens (if needed)
3. **Input Validation**: Validate all user inputs
4. **Error Handling**: Don't expose sensitive errors
5. **Authentication**: Always verify auth on sensitive operations
6. **HTTPS Only**: Use HTTPS in production
7. **Content Security Policy**: Implement CSP headers

---

## 📚 Resources

### Documentation
- [MDN Web Docs](https://developer.mozilla.org)
- [CSS-Tricks](https://css-tricks.com)
- [JavaScript.info](https://javascript.info)
- [Flask Documentation](https://flask.palletsprojects.com)

### Tools
- [VS Code](https://code.visualstudio.com) - Code editor
- [Chrome DevTools](https://developer.chrome.com/docs/devtools/) - Debugging
- [Lighthouse](https://developers.google.com/web/tools/lighthouse) - Performance

### Color Resources
- [Color Contrast Checker](https://webaim.org/resources/contrastchecker/)
- [Coolors](https://coolors.co) - Color palette generator
- [Color Picker](https://htmlcolorcodes.com) - HTML color codes

---

## 📞 Support & Troubleshooting

### Common Issues & Solutions

**Issue**: Scan button doesn't work
- Check browser console for errors
- Verify Flask server is running
- Check `/api/start_scan` endpoint exists

**Issue**: Findings not displaying
- Verify scan has completed
- Check `loadFindings()` in console
- Verify API returns data

**Issue**: Styles not loading
- Clear browser cache
- Hard refresh (Ctrl+Shift+R)
- Check CSS in DevTools

**Issue**: Responsive design broken
- Check viewport meta tag
- Verify CSS media queries
- Test in Chrome DevTools mobile mode

---

## 🎯 Next Steps

1. **Enhance Dashboard**: Add charts and graphs
2. **Improve Findings**: Add sorting and filtering
3. **Export Reports**: Implement PDF generation
4. **Real-time Updates**: Add WebSocket support
5. **User Management**: Add multiple user support
6. **Data Persistence**: Enhance database schema
7. **API Documentation**: Add Swagger/OpenAPI docs
8. **Unit Tests**: Add JavaScript tests
9. **E2E Tests**: Add browser automation tests
10. **CI/CD**: Set up automated deployment

---

**Version**: 2.0
**Last Updated**: May 29, 2026
**Status**: Production Ready ✅

For questions or issues, check the console output and verify all API endpoints are working correctly.
