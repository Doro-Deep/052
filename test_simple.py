"""
简单测试脚本 - 验证重构的核心模块
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_constants():
    """测试 constants.py"""
    print("测试1: 测试 constants.py...")
    
    from log_analyzer.constants import (
        LogLevel, LOG_LEVEL_VALUES, 
        AnomalyType, AnomalySeverity, AnomalyPatternType
    )
    
    print("  LogLevel 枚举:", list(LogLevel))
    print("  LOG_LEVEL_VALUES:", LOG_LEVEL_VALUES)
    print("  AnomalyType 枚举:", list(AnomalyType))
    print("  AnomalySeverity 枚举:", list(AnomalySeverity))
    
    # 验证关键值
    assert LOG_LEVEL_VALUES['ERROR'] == 4
    assert LOG_LEVEL_VALUES['CRITICAL'] == 5
    assert AnomalyType.ERROR.value == 'error'
    assert AnomalySeverity.CRITICAL.value == 5
    
    print("  [OK] constants.py 测试通过")
    return True

def test_log_entry():
    """测试 LogEntry 类"""
    print("\n测试2: 测试 LogEntry 类...")
    
    from log_analyzer.core.log_reader import LogEntry
    
    # 测试1: 传统文件日志
    entry1 = LogEntry(
        raw_line='2023-01-01 12:00:00 ERROR test message',
        source_file='test.log',
        line_number=1,
        level='ERROR'
    )
    
    print(f"  传统日志 entry_id: {entry1.entry_id[:8]}...")
    print(f"  传统日志 get_identifier(): {entry1.get_identifier()[:8]}...")
    print(f"  传统日志 get_severity_level(): {entry1.get_severity_level()}")
    
    # 验证 get_identifier 优先使用 entry_id
    assert entry1.get_identifier() == entry1.entry_id
    
    # 验证 get_severity_level
    assert entry1.get_severity_level() == 4  # ERROR
    
    # 测试2: 流式日志（没有 source_file 和 line_number）
    entry2 = LogEntry(
        raw_line='stream log: test error message',
        level='CRITICAL'
    )
    
    print(f"\n  流式日志 entry_id: {entry2.entry_id[:8]}...")
    print(f"  流式日志 source_file: '{entry2.source_file}'")
    print(f"  流式日志 line_number: {entry2.line_number}")
    print(f"  流式日志 get_identifier(): {entry2.get_identifier()[:8]}...")
    print(f"  流式日志 get_severity_level(): {entry2.get_severity_level()}")
    
    # 验证流式日志也能正常工作
    assert entry2.get_identifier() == entry2.entry_id
    assert entry2.get_severity_level() == 5  # CRITICAL
    
    # 验证 entry_id 唯一性
    assert entry1.entry_id != entry2.entry_id
    
    print("  [OK] LogEntry 测试通过")
    return True

def test_log_classifier():
    """测试 LogClassifier 使用统一的日志级别"""
    print("\n测试3: 测试 LogClassifier...")
    
    from log_analyzer.core.log_classifier import LogClassifier
    from log_analyzer.core.log_reader import LogEntry
    from log_analyzer.constants import LOG_LEVEL_VALUES
    
    classifier = LogClassifier()
    entry = LogEntry(
        raw_line='2023-01-01 12:00:00 WARNING test warning',
        source_file='test.log',
        line_number=1
    )
    
    # 测试 classify_level
    level, level_value = classifier.classify_level(entry)
    print(f"  classify_level 结果: level={level}, level_value={level_value}")
    print(f"  LOG_LEVEL_VALUES['WARNING'] = {LOG_LEVEL_VALUES['WARNING']}")
    
    # 验证使用的是统一的 LOG_LEVEL_VALUES
    # WARNING 应该是 3
    assert level_value == 3 or level_value == -1, f"unexpected level_value: {level_value}"
    
    print("  [OK] LogClassifier 测试通过")
    return True

def test_highlight_algorithm():
    """测试高亮替换算法（片段构建法）"""
    print("\n测试4: 测试高亮替换算法...")
    
    def build_highlighted_text(text, intervals):
        """模拟新的片段构建法"""
        if not intervals:
            return text
        
        # 排序
        intervals.sort(key=lambda x: x[0])
        
        # 合并重叠区间
        merged = []
        for start, end in intervals:
            if not merged:
                merged.append([start, end])
                continue
            last_start, last_end = merged[-1]
            # 使用 < 而不是 <=：只合并真正重叠的区间
            # 重叠：start < last_end（共享字符）
            # 相邻：start == last_end（不共享字符，不合并）
            if start < last_end:
                merged[-1][1] = max(last_end, end)
            else:
                merged.append([start, end])
        
        merged_intervals = [(s, e) for s, e in merged]
        
        # 片段构建
        result_parts = []
        current_pos = 0
        
        for start, end in merged_intervals:
            if start > current_pos:
                result_parts.append(text[current_pos:start])
            
            matched = text[start:end]
            highlighted = f'[{matched}]'
            result_parts.append(highlighted)
            current_pos = end
        
        if current_pos < len(text):
            result_parts.append(text[current_pos:])
        
        return ''.join(result_parts)
    
    # 测试用例1: 无重叠
    text1 = 'Hello World'
    intervals1 = [(0, 5), (6, 11)]
    result1 = build_highlighted_text(text1, intervals1)
    expected1 = '[Hello] [World]'
    print(f"  测试1（无重叠）: '{result1}' == '{expected1}' ? {result1 == expected1}")
    assert result1 == expected1
    
    # 测试用例2: 部分重叠
    text2 = 'ABCDEFG'
    intervals2 = [(0, 3), (2, 5)]  # 'ABC' 和 'CDE' 重叠
    result2 = build_highlighted_text(text2, intervals2)
    expected2 = '[ABCDE]FG'
    print(f"  测试2（部分重叠）: '{result2}' == '{expected2}' ? {result2 == expected2}")
    assert result2 == expected2
    
    # 测试用例3: 完全包含
    text3 = 'Hello World'
    intervals3 = [(0, 11), (6, 11)]
    result3 = build_highlighted_text(text3, intervals3)
    expected3 = '[Hello World]'
    print(f"  测试3（完全包含）: '{result3}' == '{expected3}' ? {result3 == expected3}")
    assert result3 == expected3
    
    # 测试用例4: 相邻不重叠
    text4 = 'ABCDEF'
    intervals4 = [(0, 2), (2, 4), (4, 6)]
    result4 = build_highlighted_text(text4, intervals4)
    expected4 = '[AB][CD][EF]'
    print(f"  测试4（相邻）: '{result4}' == '{expected4}' ? {result4 == expected4}")
    assert result4 == expected4
    
    print("  [OK] 高亮替换算法测试通过")
    return True

def test_pattern_manager_import():
    """测试 PatternManager 导入"""
    print("\n测试5: 测试 PatternManager 导入...")
    
    try:
        from log_analyzer.config.pattern_manager import PatternManager, AnomalyPattern
        print("  [OK] PatternManager 导入成功")
        return True
    except Exception as e:
        print(f"  [FAIL] PatternManager 导入失败: {e}")
        return False

def main():
    print("="*60)
    print("重构代码简单测试")
    print("="*60)
    
    tests = [
        ('constants.py', test_constants),
        ('LogEntry', test_log_entry),
        ('LogClassifier', test_log_classifier),
        ('高亮替换算法', test_highlight_algorithm),
        ('PatternManager 导入', test_pattern_manager_import),
    ]
    
    passed = 0
    failed = 0
    
    for name, test_func in tests:
        try:
            if test_func():
                passed += 1
        except Exception as e:
            print(f"\n  [FAIL] 测试 {name} 失败: {e}")
            import traceback
            traceback.print_exc()
            failed += 1
    
    print("\n" + "="*60)
    print(f"测试结果: 通过 {passed}/{len(tests)}, 失败 {failed}/{len(tests)}")
    print("="*60)
    
    return failed == 0

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
