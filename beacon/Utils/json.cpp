#include "json.h"
#include "crt/mymemory.h"
#include <windows.h>

// ===================== helpers =====================

static void escape_json(const MyString& src, MyString& dst) {
    dst.append("\"");
    for (usize i = 0; i < src.size(); ++i) {
        char c = src[i];
        if (c == '"') dst.append("\\\"");
        else if (c == '\\') dst.append("\\\\");
        else if (c == '\n') dst.append("\\n");
        else if (c == '\r') dst.append("\\r");
        else if (c == '\t') dst.append("\\t");
        else dst.append(&c, 1);
    }
    dst.append("\"");
}

static void num_to_str(double v, MyString& out) {
    char buf[64];
    long long int_v = (long long)v;
    int len = 0;
    if (int_v < 0) { buf[len++] = '-'; int_v = -int_v; }
    char tmp[64]; int t_len = 0;
    if (int_v == 0) tmp[t_len++] = '0';
    while (int_v > 0) { tmp[t_len++] = '0' + (int_v % 10); int_v /= 10; }
    for (int j = t_len - 1; j >= 0; --j) buf[len++] = tmp[j];
    buf[len] = '\0';
    out.append(buf);
}

// ===================== constructors =====================

Json::Json()
    : type(JsonType::Null), num_val(0), bool_val(false) {}

Json::Json(const MyString& s)
    : type(JsonType::String), str_val(s), num_val(0), bool_val(false) {}

Json::Json(const char* s)
    : type(JsonType::String), str_val(s), num_val(0), bool_val(false) {}

Json::Json(int v)
    : type(JsonType::Number), num_val((double)v), bool_val(false) {}

Json::Json(long v)
    : type(JsonType::Number), num_val((double)v), bool_val(false) {}

Json::Json(long long v)
    : type(JsonType::Number), num_val((double)v), bool_val(false) {}

Json::Json(double v)
    : type(JsonType::Number), num_val(v), bool_val(false) {}

// ===================== assignment =====================

Json& Json::operator=(int v)        { type = JsonType::Number;  num_val = (double)v; return *this; }
Json& Json::operator=(long v)       { type = JsonType::Number;  num_val = (double)v; return *this; }
Json& Json::operator=(long long v)  { type = JsonType::Number;  num_val = (double)v; return *this; }
Json& Json::operator=(double v)     { type = JsonType::Number;  num_val = v;         return *this; }

Json& Json::operator=(const MyString& s) {
    type = JsonType::String;
    str_val = s;
    return *this;
}

Json& Json::operator=(const char* s) {
    type = JsonType::String;
    str_val = MyString(s ? s : "");
    return *this;
}

Json& Json::operator=(const MyWString& w) {
    type = JsonType::String;
    if (!w.c_str() || !*w.c_str()) {
        str_val = MyString("");
        return *this;
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) {
        str_val = MyString("");
        return *this;
    }
    char* buf = (char*)malloc(len);
    if (!buf) {
        str_val = MyString("");
        return *this;
    }
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, buf, len, nullptr, nullptr);
    str_val = MyString(buf);
    free(buf);
    return *this;
}

// ===================== object access =====================

Json& Json::operator[](const MyString& key) {
    if (type == JsonType::Null) type = JsonType::Object;
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) return values[i];
    }
    keys.push_back(key);
    values.push_back(Json());
    return values[values.size() - 1];
}

Json& Json::operator[](const char* key) {
    return (*this)[MyString(key)];
}

const Json& Json::operator[](const MyString& key) const {
    static const Json empty_json;
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) return values[i];
    }
    return empty_json;
}

const Json& Json::operator[](const char* key) const {
    return (*this)[MyString(key)];
}

bool Json::contains(const MyString& key) const {
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) return true;
    }
    return false;
}

bool Json::contains(const char* key) const {
    return contains(MyString(key));
}

// ===================== value =====================

MyString Json::value(const MyString& key, const MyString& def) const {
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) {
            if (values[i].type == JsonType::String) return values[i].str_val;
            if (values[i].type == JsonType::Number) {
                MyString out;
                num_to_str(values[i].num_val, out);
                return out;
            }
            if (values[i].type == JsonType::Boolean) {
                return MyString(values[i].bool_val ? "true" : "false");
            }
            return def;
        }
    }
    return def;
}

MyString Json::value(const char* key, const char* def) const {
    return value(MyString(key), MyString(def));
}

bool Json::value(const char* key, bool def) const {
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == MyString(key)) {
            if (values[i].type == JsonType::Boolean) return values[i].bool_val;
            if (values[i].type == JsonType::Number)  return values[i].num_val != 0;
            return def;
        }
    }
    return def;
}

long long Json::value(const char* key, long long def) const {
    for (usize i = 0; i < keys.size(); ++i) {
        if (keys[i] == MyString(key)) {
            if (values[i].type == JsonType::Number)  return (long long)values[i].num_val;
            if (values[i].type == JsonType::Boolean) return values[i].bool_val ? 1 : 0;
            return def;
        }
    }
    return def;
}

// ===================== introspection =====================

bool Json::is_object() const { return type == JsonType::Object; }
bool Json::is_array()  const { return type == JsonType::Array;  }

// ===================== dump =====================

MyString Json::dump() const {
    MyString out;
    if (type == JsonType::Null)    { out.append("null"); return out; }
    if (type == JsonType::Boolean) { out.append(bool_val ? "true" : "false"); return out; }
    if (type == JsonType::String)  { escape_json(str_val, out); return out; }
    if (type == JsonType::Number)  { num_to_str(num_val, out); return out; }
    if (type == JsonType::Object) {
        out.append("{");
        for (usize i = 0; i < keys.size(); ++i) {
            if (i > 0) out.append(",");
            escape_json(keys[i], out);
            out.append(":");
            out.append(values[i].dump());
        }
        out.append("}");
        return out;
    }
    if (type == JsonType::Array) {
        out.append("[");
        for (usize i = 0; i < elements.size(); ++i) {
            if (i > 0) out.append(",");
            out.append(elements[i].dump());
        }
        out.append("]");
        return out;
    }
    return out;
}

// ===================== parser =====================

class JsonParser {
private:
    const char* data;
    usize pos;
    usize len;

    void skip_ws() {
        while (pos < len) {
            char c = data[pos];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }

    Json parse_value() {
        skip_ws();
        if (pos >= len) return Json();
        char c = data[pos];
        if (c == '{') return parse_object();
        if (c == '[') return parse_array();
        if (c == '"') return parse_string();
        if (c == 't' || c == 'f') return parse_bool();
        if (c == 'n') return parse_null();
        return parse_number();
    }

    Json parse_object() {
        Json obj;
        obj.type = JsonType::Object;
        pos++;
        skip_ws();
        if (pos < len && data[pos] == '}') { pos++; return obj; }
        while (pos < len) {
            skip_ws();
            if (pos >= len || data[pos] != '"') break;
            Json key = parse_string();
            skip_ws();
            if (pos >= len || data[pos] != ':') break;
            pos++;
            Json val = parse_value();
            obj.keys.push_back(key.str_val);
            obj.values.push_back(val);
            skip_ws();
            if (pos < len && data[pos] == ',') { pos++; continue; }
            if (pos < len && data[pos] == '}') { pos++; break; }
            break;
        }
        return obj;
    }

    Json parse_array() {
        Json arr;
        arr.type = JsonType::Array;
        pos++;
        skip_ws();
        if (pos < len && data[pos] == ']') { pos++; return arr; }
        while (pos < len) {
            arr.elements.push_back(parse_value());
            skip_ws();
            if (pos < len && data[pos] == ',') { pos++; continue; }
            if (pos < len && data[pos] == ']') { pos++; break; }
            break;
        }
        return arr;
    }

    Json parse_string() {
        Json str;
        str.type = JsonType::String;
        pos++;
        MyString& out = str.str_val;
        while (pos < len) {
            char c = data[pos++];
            if (c == '"') break;
            if (c == '\\' && pos < len) {
                char esc = data[pos++];
                if (esc == 'n') out.append("\n");
                else if (esc == 'r') out.append("\r");
                else if (esc == 't') out.append("\t");
                else if (esc == '\\') out.append("\\");
                else if (esc == '"') out.append("\"");
                else if (esc == '/') out.append("/");
                else if (esc == 'u') pos += 4;
                else out.append(&esc, 1);
            } else {
                out.append(&c, 1);
            }
        }
        return str;
    }

    Json parse_number() {
        Json num;
        num.type = JsonType::Number;
        bool is_neg = false;
        if (pos < len && data[pos] == '-') { is_neg = true; pos++; }
        double v = 0;
        while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
            v = v * 10 + (data[pos] - '0');
            pos++;
        }
        if (pos < len && data[pos] == '.') {
            pos++;
            double frac = 0.1;
            while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
                v += (data[pos] - '0') * frac;
                frac *= 0.1;
                pos++;
            }
        }
        num.num_val = is_neg ? -v : v;
        return num;
    }

    Json parse_bool() {
        Json b;
        b.type = JsonType::Boolean;
        if (data[pos] == 't') { b.bool_val = true;  pos += 4; }
        else                  { b.bool_val = false; pos += 5; }
        return b;
    }

    Json parse_null() {
        pos += 4;
        return Json();
    }

public:
    JsonParser(const char* d, usize l) : data(d), pos(0), len(l) {}
    Json parse() { return parse_value(); }
};

Json Json::parse(const MyString& text) {
    JsonParser parser(text.c_str(), text.size());
    return parser.parse();
}