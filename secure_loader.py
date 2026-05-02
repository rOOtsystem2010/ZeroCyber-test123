#!/usr/bin/env python3
"""
وحدة التحميل الآمن - معالجة آمنة للملفات والبيانات
"""

import pickle
import torch
import yaml
import json
import logging
from typing import Any, Dict, Optional, Union
from pathlib import Path

logger = logging.getLogger("ZeroCyber.SecureLoader")


class SecureLoader:
    """محمل آمن للملفات يمنع الثغرات الأمنية"""
    
    @staticmethod
    def safe_torch_load(file_path: str, map_location: str = 'cpu') -> Optional[Any]:
        """تحميل آمن لملفات torch مع منع RCE"""
        try:
            # دائماً استخدم weights_only=True لمنع تنفيذ الكود الخبيث
            return torch.load(file_path, map_location=map_location, weights_only=True)
        except Exception as e:
            logger.error(f"خطأ في تحميل torch آمن: {e}")
            return None
    
    @staticmethod
    def safe_pickle_load(file_path: str) -> Optional[Any]:
        """تحميل آمن لملفات pickle مع تقييد صارم"""
        try:
            # استخدام RestrictedPickleLoader لمنع تنفيذ الكود الخبيث
            class RestrictedUnpickler(pickle.Unpickler):
                def find_class(self, module, name):
                    # السماح فقط بالفئات الآمنة
                    safe_modules = {
                        'builtins': ['int', 'float', 'str', 'list', 'dict', 'tuple', 'set'],
                        'collections': ['defaultdict', 'OrderedDict', 'Counter'],
                        'numpy': ['ndarray', 'dtype'],
                        'torch': ['Tensor', 'Size'],
                    }
                    
                    if module in safe_modules and name in safe_modules[module]:
                        return super().find_class(module, name)
                    
                    # رفض أي فئات أخرى
                    raise pickle.UnpicklingError(f"فئة غير مسموح بها: {module}.{name}")
            
            with open(file_path, 'rb') as f:
                return RestrictedUnpickler(f).load()
                
        except Exception as e:
            logger.error(f"خطأ في تحميل pickle آمن: {e}")
            return None
    
    @staticmethod
    def safe_yaml_load(file_path: str) -> Optional[Dict]:
        """تحميل آمن لملفات YAML مع منع تنفيذ الكود"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                # استخدام yaml.SafeLoader لمنع تنفيذ الكود الخبيث
                return yaml.safe_load(f)
        except Exception as e:
            logger.error(f"خطأ في تحميل YAML آمن: {e}")
            return None
    
    @staticmethod
    def safe_json_load(file_path: str) -> Optional[Dict]:
        """تحميل آمن لملفات JSON"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"خطأ في تحميل JSON آمن: {e}")
            return None
    
    @staticmethod
    def validate_file_path(file_path: str, allowed_extensions: list = None) -> bool:
        """التحقق من صحة مسار الملف"""
        try:
            path = Path(file_path)
            
            # التحقق من وجود الملف
            if not path.exists():
                logger.error(f"الملف غير موجود: {file_path}")
                return False
            
            # التحقق من أنه ملف وليس مجلد
            if not path.is_file():
                logger.error(f"المسار ليس ملفاً: {file_path}")
                return False
            
            # التحقق من الامتداد المسموح به
            if allowed_extensions:
                if path.suffix.lower() not in allowed_extensions:
                    logger.error(f"امتداد الملف غير مسموح به: {path.suffix}")
                    return False
            
            # التحقق من حجم الملف (الحد الأقصى 10MB)
            max_size = 10 * 1024 * 1024  # 10MB
            if path.stat().st_size > max_size:
                logger.error(f"حجم الملف كبير جداً: {path.stat().st_size} bytes")
                return False
            
            return True
            
        except Exception as e:
            logger.error(f"خطأ في التحقق من الملف: {e}")
            return False
    
    @staticmethod
    def safe_eval(expression: str, allowed_names: dict = None) -> Any:
        """تقييم آمن للتعبيرات الرياضية فقط"""
        try:
            if allowed_names is None:
                allowed_names = {
                    '__builtins__': {},
                    'abs': abs,
                    'min': min,
                    'max': max,
                    'sum': sum,
                    'len': len,
                    'range': range,
                    'int': int,
                    'float': float,
                    'str': str,
                    'list': list,
                    'dict': dict,
                    'tuple': tuple,
                    'set': set,
                }
            
            # التحقق من عدم وجود دوال خطرة
            dangerous_keywords = ['import', 'exec', 'eval', 'compile', 'open', 'file', 
                                'input', 'raw_input', '__import__', 'reload', 'vars', 
                                'globals', 'locals', 'dir', 'hasattr', 'getattr', 
                                'setattr', 'delattr', 'callable', 'isinstance']
            
            for keyword in dangerous_keywords:
                if keyword in expression:
                    raise ValueError(f"كلمة مفتاحية خطرة محظورة: {keyword}")
            
            return eval(expression, allowed_names, {})
            
        except Exception as e:
            logger.error(f"خطأ في التقييم الآمن: {e}")
            return None


# دالة مساعدة للكشف عن الاستخدام غير الآمن
def detect_insecure_usage(file_path: str) -> list:
    """كشف الاستخدام غير الآمن للدوال الخطرة في ملف"""
    findings = []
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            lines = content.split('\n')
        
        # قائمة الأنماط الخطرة
        dangerous_patterns = [
            (r'torch\.load\([^)]*\)\s*weights_only\s*=\s*False', 
             'torch.load() مع weights_only=False - ثغرة RCE محتملة'),
            (r'pickle\.load\([^)]*\)', 
             'pickle.load() غير آمن - استخدم safe_pickle_load()'),
            (r'yaml\.load\([^)]*\)', 
             'yaml.load() غير آمن - استخدم yaml.safe_load()'),
            (r'eval\([^)]*\)', 
             'eval() غير آمن - استخدم safe_eval()'),
            (r'exec\([^)]*\)', 
             'exec() غير آمن - تجنبه تماماً'),
            (r'os\.system\([^)]*\)', 
             'os.system() غير آمن - استخدم subprocess'),
            (r'subprocess\.call\([^)]*\s*shell\s*=\s*True', 
             'subprocess مع shell=True - ثغرة حقن أوامر'),
        ]
        
        import re
        for line_num, line in enumerate(lines, 1):
            for pattern, description in dangerous_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        'line': line_num,
                        'description': description,
                        'code': line.strip(),
                        'severity': 'CRITICAL'
                    })
    
    except Exception as e:
        logger.error(f"خطأ في كشف الاستخدام غير الآمن: {e}")
    
    return findings


# مثال على الاستخدام الآمن
def secure_checkpoint_loading(checkpoint_path: str):
    """مثال على تحميل نقاط التحقق بشكل آمن"""
    if not SecureLoader.validate_file_path(checkpoint_path, ['.pt', '.pth', '.pkl']):
        return None
    
    # التحقق من عدم وجود استخدام غير آمن
    insecure_usage = detect_insecure_usage(checkpoint_path)
    if insecure_usage:
        logger.warning(f"تم العثور على استخدام غير آمن في {checkpoint_path}")
        for finding in insecure_usage:
            logger.warning(f"السطر {finding['line']}: {finding['description']}")
    
    # التحميل الآمن
    return SecureLoader.safe_torch_load(checkpoint_path)
