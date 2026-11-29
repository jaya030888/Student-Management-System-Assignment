require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB connected"))
  .catch((err) => console.log(err));

const User = mongoose.model(
  "User",
  new mongoose.Schema({
    name: { type: String, required: true },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
    },
    password: { type: String, required: true },
    role: {
      type: String,
      enum: ["admin", "student"],
      default: "student",
    },
  })
);

const Student = mongoose.model(
  "Student",
  new mongoose.Schema(
    {
      name: { type: String, required: true },
      email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
      },
      age: { type: Number, required: true, min: 1 },
      marks: { type: Number, required: true, min: 0, max: 100 },
      city: { type: String, required: true },
      department: { type: String, required: true },
    },
    { timestamps: true }
  )
);


app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "All fields required" });
    }

    const existingUser = await User.findOne({ email });

    if (existingUser) {
      return res.status(409).json({ message: "Email already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      name,
      email,
      password: hashedPassword,
      role: "student",
    });

    res.status(201).json({
      message: "User registered",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const match = await bcrypt.compare(password, user.password);

    if (!match) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    const token = jwt.sign(
      { id: user._id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});


const authenticate = (req, res, next) => {
  try {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Token required" });
    }

    const token = header.split(" ")[1];

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;

    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired token" });
  }
};


const adminOnly = (req, res, next) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Admin access required" });
  }

  next();
};

app.post("/api/students", authenticate, adminOnly, async (req, res) => {
  try {
    const student = await Student.create(req.body);

    res.status(201).json({
      message: "Student created",
      student,
    });
  } catch (err) {
    if (err.code === 11000) {
      return res.status(409).json({ message: "Student email already exists" });
    }

    res.status(400).json({ message: err.message });
  }
});

app.get("/api/students", authenticate, async (req, res) => {
  try {
    const {
      city,
      department,
      minMarks,
      minAge,
      maxAge,
      sort,
      page = 1,
      limit = 10,
    } = req.query;

    const filter = {};

    if (city) filter.city = { $regex: city, $options: "i" };
    if (department) filter.department = { $regex: department, $options: "i" };

    if (minMarks !== undefined) {
      const marks = Number(minMarks);

      if (!Number.isFinite(marks) || marks < 0 || marks > 100) {
        return res.status(400).json({ message: "Invalid minMarks" });
      }

      filter.marks = { $gt: marks };
    }

    if (minAge !== undefined || maxAge !== undefined) {
      filter.age = {};

      if (minAge !== undefined) {
        const age = Number(minAge);
        if (!Number.isFinite(age) || age < 1) {
          return res.status(400).json({ message: "Invalid minAge" });
        }
        filter.age.$gte = age;
      }

      if (maxAge !== undefined) {
        const age = Number(maxAge);
        if (!Number.isFinite(age) || age < 1) {
          return res.status(400).json({ message: "Invalid maxAge" });
        }
        filter.age.$lte = age;
      }

      if (minAge !== undefined && maxAge !== undefined &&
          Number(minAge) > Number(maxAge)) {
        return res.status(400).json({ message: "minAge exceeds maxAge" });
      }
    }

    const pageNum = Number(page);
    const limitNum = Number(limit);

    if (!Number.isInteger(pageNum) || !Number.isInteger(limitNum) ||
        pageNum < 1 || limitNum < 1 || limitNum > 100) {
      return res.status(400).json({ message: "Invalid page or limit" });
    }

    let sortOption = { createdAt: -1 };

    if (sort === "asc") sortOption = { marks: 1 };
    if (sort === "desc") sortOption = { marks: -1 };

    if (sort && !["asc", "desc"].includes(sort)) {
      return res.status(400).json({ message: "sort must be asc or desc" });
    }

    const skip = (pageNum - 1) * limitNum;

    const [students, total] = await Promise.all([
      Student.find(filter)
        .sort(sortOption)
        .skip(skip)
        .limit(limitNum),
      Student.countDocuments(filter),
    ]);

    res.json({
      page: pageNum,
      limit: limitNum,
      totalStudents: total,
      totalPages: Math.ceil(total / limitNum),
      students,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/api/students/:id", authenticate, async (req, res) => {
  try {
    const student = await Student.findById(req.params.id);

    if (!student) {
      return res.status(404).json({ message: "Student not found" });
    }

    res.json(student);
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json({ message: "Invalid student ID" });
    }

    res.status(500).json({ message: err.message });
  }
});

app.put("/api/students/:id", authenticate, adminOnly, async (req, res) => {
  try {
    const student = await Student.findByIdAndUpdate(
      req.params.id,
      req.body,
      { new: true, runValidators: true }
    );

    if (!student) {
      return res.status(404).json({ message: "Student not found" });
    }

    res.json({
      message: "Student updated",
      student,
    });
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json({ message: "Invalid student ID" });
    }

    if (err.code === 11000) {
      return res.status(409).json({ message: "Student email already exists" });
    }

    res.status(400).json({ message: err.message });
  }
});

app.delete("/api/students/:id", authenticate, adminOnly, async (req, res) => {
  try {
    const student = await Student.findByIdAndDelete(req.params.id);

    if (!student) {
      return res.status(404).json({ message: "Student not found" });
    }

    res.json({ message: "Student deleted" });
  } catch (err) {
    if (err.name === "CastError") {
      return res.status(400).json({ message: "Invalid student ID" });
    }

    res.status(500).json({ message: err.message });
  }
});

app.get("/", (req, res) => {
  res.send("Student API is running");
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
