from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import os
import json
from datetime import datetime
import zipfile
import xml.etree.ElementTree as ET
from urllib.parse import urlparse


@app.route('/api/check-apk', methods=['POST'])
def check_apk():
    """Scan uploaded APK file for security threats"""
    if 'apk' not in request.files:
        return jsonify({'error': 'No APK file provided'}), 400
    
    file = request.files['apk']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    if not file.filename.endswith('.apk'):
        return jsonify({'error': 'Invalid file type. Please upload an APK file.'}), 400
    
    try:
        # Save temporary file
        temp_path = f"/tmp/{datetime.now().timestamp()}.apk"
        file.save(temp_path)
        
        # Extract APK and analyze
        result = analyze_apk_file(temp_path)
        
        # Clean up
        if os.path.exists(temp_path):
            os.remove(temp_path)
        
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': f'Error processing APK: {str(e)}'}), 500

@app.route('/api/check-apk-package', methods=['POST'])
def check_apk_package():
    """Check package name for known malicious apps"""
    data = request.json
    package_name = data.get('package_name', '').strip()
    
    if not package_name:
        return jsonify({'error': 'Package name required'}), 400
    
    # Validate package name format
    if not re.match(r'^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$', package_name, re.IGNORECASE):
        return jsonify({'error': 'Invalid package name format'}), 400
    
    result = check_package_reputation(package_name)
    return jsonify(result)

def analyze_apk_file(apk_path):
    """Analyze APK file structure and manifest"""
    flags = []
    risk_score = 0
    app_info = {}
    
    try:
        with zipfile.ZipFile(apk_path, 'r') as apk:
            # Extract AndroidManifest.xml
            manifest_data = apk.read('AndroidManifest.xml')
            permissions = extract_permissions(manifest_data)
            
            # Check for suspicious permissions
            suspicious_perms = {
                'android.permission.READ_CONTACTS': {'severity': 'high', 'desc': 'Reads contact list'},
                'android.permission.READ_CALL_LOG': {'severity': 'high', 'desc': 'Accesses call history'},
                'android.permission.READ_SMS': {'severity': 'high', 'desc': 'Reads SMS messages'},
                'android.permission.SEND_SMS': {'severity': 'high', 'desc': 'Sends SMS (can cause charges)'},
                'android.permission.RECORD_AUDIO': {'severity': 'medium', 'desc': 'Records audio'},
                'android.permission.ACCESS_FINE_LOCATION': {'severity': 'medium', 'desc': 'Accesses GPS location'},
                'android.permission.CAMERA': {'severity': 'medium', 'desc': 'Accesses camera'},
                'android.permission.ACCESS_COARSE_LOCATION': {'severity': 'low', 'desc': 'Approximate location'},
            }
            
            for perm in permissions:
                if perm in suspicious_perms:
                    flag_info = suspicious_perms[perm]
                    flags.append({
                        'name': 'Suspicious Permission',
                        'description': f'{perm}: {flag_info["desc"]}',
                        'severity': flag_info['severity']
                    })
                    risk_score += 15 if flag_info['severity'] == 'high' else 10 if flag_info['severity'] == 'medium' else 5
            
            # Check for native libraries (potential obfuscation)
            if any('lib/' in name for name in apk.namelist()):
                flags.append({
                    'name': 'Native Libraries',
                    'description': 'Contains native code (may be obfuscated)',
                    'severity': 'medium'
                })
                risk_score += 8
            
            # Check for classes.dex (obfuscation indicator)
            if 'classes.dex' in apk.namelist():
                flags.append({
                    'name': 'Executable Code',
                    'description': 'Contains compiled bytecode',
                    'severity': 'low'
                })
            
            # Check file count (suspicious if too many files)
            if len(apk.namelist()) > 5000:
                flags.append({
                    'name': 'Large File Count',
                    'description': f'Unusually large APK ({len(apk.namelist())} files)',
                    'severity': 'medium'
                })
                risk_score += 5
                
    except Exception as e:
        flags.append({
            'name': 'Parse Error',
            'description': f'Could not fully analyze APK: {str(e)}',
            'severity': 'low'
        })
    
    risk_score = min(100, risk_score)
    message = get_risk_message(risk_score)
    
    return {
        'risk_score': risk_score,
        'message': message,
        'flags': flags,
        'app_info': app_info
    }

def extract_permissions(manifest_data):
    """Extract permissions from AndroidManifest.xml"""
    permissions = []
    try:
        # Simple regex extraction (XML parsing can be complex)
        pattern = rb'<uses-permission[^>]*android:name="([^"]*)"'
        matches = re.findall(pattern, manifest_data)
        permissions = [m.decode('utf-8') for m in matches]
    except:
        pass
    return permissions

def check_package_reputation(package_name):
    """Check if package is known to be malicious"""
    # Simulated malware database
    known_malware = {
        'com.fake.banking': 'Banking trojan',
        'com.virus.ransomware': 'Ransomware',
        'com.spyware.tracker': 'Spyware detected',
    }
    
    flags = []
    risk_score = 0
    
    # Check against known malware list
    if package_name in known_malware:
        flags.append({
            'name': 'Known Malware',
            'description': f'This package is known to be malicious: {known_malware[package_name]}',
            'severity': 'high'
        })
        risk_score = 95
    else:
        # Check for suspicious naming patterns
        suspicious_patterns = [
            (r'fake|spam|virus|malware|trojan', 'Suspicious naming pattern'),
            (r'admin|system|google|facebook|bank', 'Impersonation attempt'),
            (r'update|security|cleaner', 'Potentially unwanted software'),
        ]
        
        for pattern, description in suspicious_patterns:
            if re.search(pattern, package_name, re.IGNORECASE):
                flags.append({
                    'name': 'Suspicious Pattern',
                    'description': f'Package name contains: {description}',
                    'severity': 'medium'
                })
                risk_score += 25
    
    message = get_risk_message(risk_score)
    
    return {
        'risk_score': min(100, risk_score),
        'message': message,
        'flags': flags,
        'app_info': {
            'package': package_name,
            'name': package_name.split('.')[-1].title()
        }
    }
